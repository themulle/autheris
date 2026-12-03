namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Declarative Git synchronisation for HTTP/REST API definitions into the Governance DB (<c>TABLES.http_endpoint_json</c>).
/// Validates the entire commit before any write, rejects plaintext secrets fail-closed, enforces outbound egress and
/// OAuth2 token URL policies on both <see cref="PlanAsync"/> and <see cref="ApplyAsync"/>, idempotently upserts declared
/// endpoints, and soft-deactivates removed Git-managed endpoints to preserve consent and audit history.
/// </summary>
public sealed partial class HttpApiSyncService(
    ITableMetadataRepository metadataRepository,
    IAuditWriter audit,
    IOptions<GatewayOptions>? options = null,
    ICatalogWriteScopeFactory? catalogWriteScopes = null,
    TimeProvider? timeProvider = null)
{
    public const string ManagedDocumentationSource = "HttpApiGitSync";
    public const string ManagedByMetaKey = "managed_by";
    public const string ManagedByMetaValue = "git_http_api_sync";
    public const string ApiSourceMetaKey = "api_source";
    public const string GitCommitMetaKey = "git_commit";
    public const string DeactivatedByMetaKey = "deactivated_by";
    public const string DeactivatedBySyncValue = "sync";
    public const string DeactivatedByAdminDriftReason = "DEACTIVATED_BY_ADMIN";

    internal const int MaxDeactivationsPerSync = 50;
    private const int DefaultPageSize = 500;
    private const int DefaultMaxPages = 20;

    internal int ScanPageSize { get; init; } = DefaultPageSize;
    internal int ScanMaxPages { get; init; } = DefaultMaxPages;

    private readonly ITableMetadataRepository _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly IOptions<GatewayOptions>? _options = options;
    private readonly ICatalogWriteScopeFactory? _catalogWriteScopes = catalogWriteScopes;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    [GeneratedRegex(@"\A[0-9a-fA-F]{7,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex CommitRegex();

    private sealed record PlannedWork(HttpApiSyncItem Item, TableMetadata? WritePayload);

    private sealed record BuildOutcome(IReadOnlyList<PlannedWork> Work, IReadOnlyList<string> Warnings);

    /// <summary>Returns true when <paramref name="path"/> has a declarative HTTP/REST API sync extension.</summary>
    public static bool IsHttpApiSyncFile(string? path) =>
        !string.IsNullOrWhiteSpace(path) &&
        (path.EndsWith(".api.yaml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".api.yml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.json", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.yaml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.yml", StringComparison.OrdinalIgnoreCase));

    /// <summary>Validates the commit and computes the Create/Update/Unchanged/Deactivate/Drift diff without mutating the Governance DB.</summary>
    public async Task<HttpApiSyncResult> PlanAsync(HttpApiSyncRequest request, CancellationToken ct = default)
    {
        var outcome = await BuildAsync(request, ct).ConfigureAwait(false);
        return new HttpApiSyncResult(
            request.Commit,
            Applied: false,
            outcome.Work.Select(static w => w.Item).ToList(),
            outcome.Warnings);
    }

    /// <summary>Validates and applies the commit idempotently, upserting declared endpoints and soft-deactivating removed ones.</summary>
    public async Task<HttpApiSyncResult> ApplyAsync(HttpApiSyncRequest request, CancellationToken ct = default)
    {
        var outcome = await BuildAsync(request, ct).ConfigureAwait(false);
        var pendingWrites = outcome.Work
            .Where(static w => w.WritePayload is not null && w.Item.Action is HttpApiSyncAction.Create or HttpApiSyncAction.Update or HttpApiSyncAction.Deactivate)
            .Select(static w => w.WritePayload!)
            .ToList();

        if (pendingWrites.Count > 0)
        {
            await using var writeScope = CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "http-api-git-sync");
            await _metadataRepository.UpsertBatchWithFallbackAsync(pendingWrites, ct).ConfigureAwait(false);
        }

        var result = new HttpApiSyncResult(
            request.Commit,
            Applied: true,
            outcome.Work.Select(static w => w.Item).ToList(),
            outcome.Warnings);

        await AuditAsync(
            AuditEventTypes.HttpApiSyncApplied,
            request,
            "ALLOW",
            new
            {
                created = result.Count(HttpApiSyncAction.Create),
                updated = result.Count(HttpApiSyncAction.Update),
                unchanged = result.Count(HttpApiSyncAction.Unchanged),
                deactivated = result.Count(HttpApiSyncAction.Deactivate),
                drift = result.Count(HttpApiSyncAction.Drift),
                syncOriginated = true
            },
            ct).ConfigureAwait(false);

        return result;
    }

    private async Task<BuildOutcome> BuildAsync(HttpApiSyncRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            return await BuildCoreAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpApiSyncRejectedException ex)
        {
            await AuditAsync(
                AuditEventTypes.HttpApiSyncRejected,
                request,
                "DENY",
                new { phase = "validate", reason = ex.Reason, fileIndex = ex.FileIndex },
                ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<BuildOutcome> BuildCoreAsync(HttpApiSyncRequest request, CancellationToken ct)
    {
        var caller = request.Caller;
        if (caller is null || !caller.ViaSyncPath || string.IsNullOrWhiteSpace(caller.Tenant.Value))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.NotAllowed);
        }

        if (string.IsNullOrEmpty(request.Commit) || !CommitRegex().IsMatch(request.Commit))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.CommitInvalid);
        }

        var entries = HttpApiSyncFileParser.Parse(request.Files ?? [], _options?.Value.Egress);
        var warnings = new List<string>();
        var desiredList = new List<(string SourceName, TableMetadata Metadata)>();
        var declaredIds = new HashSet<TableIdentifier>();
        var scannedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { caller.Tenant.Value };

        foreach (var entry in entries)
        {
            var domain = string.IsNullOrWhiteSpace(entry.Domain) ? caller.Tenant.Value : entry.Domain;
            if (!caller.IsClusterAdmin && !string.Equals(domain, caller.Tenant.Value, StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.DomainNotAllowed,
                    entry.MetadataFileIndex,
                    "Sync caller may only manage HTTP APIs in its own tenant domain.");
            }

            ValidateEntrySecretRefNamespace(entry, domain);

            scannedDomains.Add(domain);
            var schema = entry.Schema ?? entry.SourceName;
            var extracted = ExtractEndpoints(entry, domain, schema, request.Commit, warnings);
            foreach (var metadata in extracted)
            {
                if (!declaredIds.Add(metadata.Identifier))
                {
                    throw new HttpApiSyncRejectedException(
                        HttpApiSyncReasons.DuplicateEndpoint,
                        entry.OpenApiFileIndex,
                        $"Duplicate endpoint '{metadata.Identifier}'.");
                }

                desiredList.Add((entry.SourceName, metadata));
            }
        }

        // Load existing tables in the scanned domains (including inactive so re-activation works cleanly).
        var existingById = new Dictionary<TableIdentifier, TableMetadata>();
        foreach (var domain in scannedDomains)
        {
            var domainTables = await ScanDomainTablesAsync(domain, ct).ConfigureAwait(false);
            foreach (var t in domainTables)
            {
                existingById[t.Identifier] = t;
            }
        }

        var work = new List<PlannedWork>(desiredList.Count);
        foreach (var (sourceName, incoming) in desiredList)
        {
            TableMetadata? existing = existingById.GetValueOrDefault(incoming.Identifier);
            if (existing is null)
            {
                try
                {
                    existing = await _metadataRepository.GetTableMetadataAsync(incoming.Identifier, ct).ConfigureAwait(false);
                }
                catch (TableMetadataUnavailableException)
                {
                    work.Add(new PlannedWork(
                        new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Drift, "METADATA_UNAVAILABLE"),
                        null));
                    continue;
                }
            }

            if (existing is null)
            {
                work.Add(new PlannedWork(
                    new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Create),
                    incoming));
                continue;
            }

            if (!IsGitManaged(existing))
            {
                work.Add(new PlannedWork(
                    new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Drift, "NOT_GIT_MANAGED"),
                    null));
                continue;
            }

            if (!existing.Table.IsActive && !IsDeactivatedBySync(existing))
            {
                work.Add(new PlannedWork(
                    new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Drift, DeactivatedByAdminDriftReason),
                    null));
                continue;
            }

            var merged = MergeGitManagedTable(incoming, existing);
            var action = AreEquivalent(existing, merged) ? HttpApiSyncAction.Unchanged : HttpApiSyncAction.Update;
            work.Add(new PlannedWork(
                new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, action),
                action == HttpApiSyncAction.Update ? merged : null));
        }

        // Soft-deactivate Git-managed HTTP declarative endpoints that were removed from Git.
        var deactivations = new List<PlannedWork>();
        foreach (var existing in existingById.Values)
        {
            if (existing.Table.DataSourceType != DataSourceType.HttpDeclarative ||
                !existing.Table.IsActive ||
                !IsGitManaged(existing) ||
                declaredIds.Contains(existing.Identifier))
            {
                continue;
            }

            var updatedMeta = existing.Table.SourceMeta is not null
                ? new Dictionary<string, string>(existing.Table.SourceMeta, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            updatedMeta[ManagedByMetaKey] = ManagedByMetaValue;
            updatedMeta[GitCommitMetaKey] = request.Commit;
            updatedMeta[DeactivatedByMetaKey] = DeactivatedBySyncValue;

            var deactivated = existing with
            {
                Table = existing.Table with
                {
                    IsActive = false,
                    SourceMeta = updatedMeta
                }
            };

            var sourceName = updatedMeta.TryGetValue(ApiSourceMetaKey, out var src) && !string.IsNullOrWhiteSpace(src)
                ? src
                : existing.Identifier.Schema;

            deactivations.Add(new PlannedWork(
                new HttpApiSyncItem(existing.Identifier.Domain, existing.Identifier.Schema, existing.Identifier.TableName, sourceName, HttpApiSyncAction.Deactivate),
                deactivated));
        }

        if (deactivations.Count > MaxDeactivationsPerSync)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyDeactivations);
        }

        work.AddRange(deactivations);
        return new BuildOutcome(work, warnings);
    }

    private static void ValidateEntrySecretRefNamespace(ParsedHttpApiEntry entry, string domain)
    {
        if (string.IsNullOrWhiteSpace(entry.Auth.SecretRef))
        {
            return;
        }

        try
        {
            var domainPrefix = DatasourceSecretRefPolicy.DomainPrefix(domain);
            DatasourceSecretRefPolicy.ValidateClientRef(entry.Auth.SecretRef, domainPrefix);
        }
        catch (ArgumentException)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.SecretRefInvalid,
                entry.MetadataFileIndex,
                "secretRef must be inside the target domain's datasource secret namespace.");
        }
    }

    private async Task<List<TableMetadata>> ScanDomainTablesAsync(string domain, CancellationToken ct)
    {
        var results = new List<TableMetadata>();
        string? after = null;
        var exhausted = false;

        for (var page = 0; page < ScanMaxPages; page++)
        {
            var batch = await _metadataRepository.QueryTablesAsync(
                new CatalogTableQuery(DataSource: domain, IncludeInactive: true, Limit: ScanPageSize, After: after),
                ct).ConfigureAwait(false);
            results.AddRange(batch.Items);
            if (string.IsNullOrEmpty(batch.NextAfter))
            {
                exhausted = true;
                break;
            }

            after = batch.NextAfter;
        }

        if (!exhausted)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyTables);
        }

        return results;
    }

    private static List<TableMetadata> ExtractEndpoints(
        ParsedHttpApiEntry entry,
        string domain,
        string schema,
        string commit,
        List<string> warnings)
    {
        using var doc = JsonDocument.Parse(entry.OpenApiJson);
        var root = doc.RootElement;

        var pathMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("paths", out var paths) && paths.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in paths.EnumerateObject())
            {
                var pathStr = p.Name;
                var segments = pathStr.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length > 0)
                {
                    pathMap[segments[^1]] = pathStr;
                }

                if (p.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var op in p.Value.EnumerateObject())
                    {
                        var method = op.Name.ToUpperInvariant();
                        if (method is "POST" or "PUT" or "DELETE" or "PATCH")
                        {
                            warnings.Add($"Skipped non-GET operation '{method} {pathStr}' in source '{entry.SourceName}'.");
                        }
                    }
                }
            }
        }

        JsonElement schemasObj = default;
        var schemasFound = false;
        if (root.TryGetProperty("components", out var components) &&
            components.TryGetProperty("schemas", out var schemas) &&
            schemas.ValueKind == JsonValueKind.Object)
        {
            schemasObj = schemas;
            schemasFound = true;
        }
        else if (root.TryGetProperty("definitions", out var defs) && defs.ValueKind == JsonValueKind.Object)
        {
            schemasObj = defs;
            schemasFound = true;
        }

        if (!schemasFound)
        {
            warnings.Add($"OpenAPI specification for '{entry.SourceName}' has no 'components.schemas' or 'definitions'.");
            return [];
        }

        var results = new List<TableMetadata>();
        foreach (var schemaProp in schemasObj.EnumerateObject())
        {
            var schemaName = schemaProp.Name;
            var schemaObj = schemaProp.Value;
            if (schemaObj.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var schemaDesc = schemaObj.TryGetProperty("description", out var descProp) && descProp.ValueKind == JsonValueKind.String
                ? descProp.GetString()
                : null;
            var schemaLongDesc = schemaObj.TryGetProperty("x-long-description", out var longDescProp) && longDescProp.ValueKind == JsonValueKind.String
                ? longDescProp.GetString()
                : null;

            var columns = new List<TableColumn>();
            var flaggedColumns = new List<TableColumn>();

            if (schemaObj.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in props.EnumerateObject())
                {
                    var colVal = prop.Value;
                    if (colVal.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var typeStr = colVal.TryGetProperty("type", out var tp) && tp.ValueKind == JsonValueKind.String
                        ? tp.GetString() ?? "string"
                        : "string";
                    var formatStr = colVal.TryGetProperty("format", out var fp) && fp.ValueKind == JsonValueKind.String
                        ? fp.GetString()
                        : null;
                    var colDesc = colVal.TryGetProperty("description", out var cdp) && cdp.ValueKind == JsonValueKind.String
                        ? cdp.GetString()
                        : null;
                    var colLongDesc = colVal.TryGetProperty("x-long-description", out var cldp) && cldp.ValueKind == JsonValueKind.String
                        ? cldp.GetString()
                        : null;
                    var flagged = colVal.TryGetProperty("x-sensitive", out var xSens) && xSens.ValueKind == JsonValueKind.True;
                    var effectiveType = !string.IsNullOrWhiteSpace(formatStr) ? formatStr : typeStr;

                    var metaDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    if (colVal.TryGetProperty("x-dbt-meta", out var xMeta) && xMeta.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var xm in xMeta.EnumerateObject())
                        {
                            metaDict[xm.Name] = JsonValueText.From(xm.Value);
                        }
                    }

                    var column = new TableColumn
                    {
                        ColumnName = prop.Name,
                        DataType = effectiveType,
                        Description = colDesc,
                        LongDescription = colLongDesc,
                        DocumentationSource = ManagedDocumentationSource,
                        Meta = metaDict
                    };
                    columns.Add(column);
                    if (flagged)
                    {
                        flaggedColumns.Add(column);
                    }
                }
            }

            if (columns.Count == 0)
            {
                warnings.Add($"Schema '{schemaName}' in source '{entry.SourceName}' has no object properties. Skipped.");
                continue;
            }

            var resolvedPath = pathMap.TryGetValue(schemaName, out var pMatch)
                ? pMatch
                : (pathMap.TryGetValue(schemaName + "s", out var plMatch) ? plMatch : $"/{schemaName.ToLowerInvariant()}");

            var tableName = schemaName.ToLowerInvariant();
            var tableId = new TableIdentifier(domain, schema, tableName);

            var sourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [ManagedByMetaKey] = ManagedByMetaValue,
                [ApiSourceMetaKey] = entry.SourceName,
                [GitCommitMetaKey] = commit
            };

            var metadata = new TableMetadata
            {
                Identifier = tableId,
                OwnerTenantId = domain,
                Table = new Table
                {
                    SourceName = domain,
                    SchemaName = schema,
                    TableName = tableName,
                    DisplayName = schemaName,
                    Description = schemaDesc,
                    LongDescription = schemaLongDesc,
                    DocumentationSource = ManagedDocumentationSource,
                    DataSourceType = DataSourceType.HttpDeclarative,
                    IsActive = true,
                    Tags = entry.Tags,
                    SourceMeta = sourceMeta,
                    HttpEndpoint = new HttpEndpointDescriptor
                    {
                        Name = schemaName,
                        BaseUrl = entry.BaseUrl,
                        PathTemplate = resolvedPath,
                        Method = "GET",
                        AuthMode = entry.Auth.AuthMode,
                        ApiKeyHeaderName = entry.Auth.ApiKeyHeaderName,
                        ApiKeySecretName = entry.Auth.SecretRef,
                        OAuth2 = entry.Auth.OAuth2,
                        Pagination = entry.DefaultPagination
                    }
                },
                Columns = columns,
                ColumnClassifications = ClassificationMetadata.AssignPii(flaggedColumns, "OPENAPI")
            };

            results.Add(metadata);
        }

        return results;
    }

    internal static bool IsDeactivatedBySync(TableMetadata table) =>
        table.Table.SourceMeta is not null &&
        table.Table.SourceMeta.TryGetValue(DeactivatedByMetaKey, out var value) &&
        string.Equals(value, DeactivatedBySyncValue, StringComparison.OrdinalIgnoreCase);

    internal static bool IsGitManaged(TableMetadata table)
    {
        if (table.Table.DataSourceType != DataSourceType.HttpDeclarative)
        {
            return false;
        }

        if (string.Equals(table.Table.DocumentationSource, ManagedDocumentationSource, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return table.Table.SourceMeta is not null &&
               table.Table.SourceMeta.TryGetValue(ManagedByMetaKey, out var managedBy) &&
               string.Equals(managedBy, ManagedByMetaValue, StringComparison.OrdinalIgnoreCase);
    }

    private static TableMetadata MergeGitManagedTable(TableMetadata incoming, TableMetadata existing)
    {
        // Preserve all governance protections (masking rules, classifications, required filters, min group size, discovery flags)
        // via CatalogGovernanceRatchet, then apply the Git-owned HTTP endpoint, active state, tags, and sync metadata.
        var ratcheted = CatalogGovernanceRatchet.Merge(incoming, existing);
        var endpoint = incoming.Table.HttpEndpoint;
        if (endpoint is not null && existing.Table.HttpEndpoint is { Id: var existingEndpointId } && existingEndpointId != Guid.Empty)
        {
            endpoint = new HttpEndpointDescriptor
            {
                Id = existingEndpointId,
                Name = endpoint.Name,
                BaseUrl = endpoint.BaseUrl,
                PathTemplate = endpoint.PathTemplate,
                Method = endpoint.Method,
                AuthMode = endpoint.AuthMode,
                ApiKeyHeaderName = endpoint.ApiKeyHeaderName,
                ApiKeySecretName = endpoint.ApiKeySecretName,
                OAuth2 = endpoint.OAuth2,
                ForwardHeaders = endpoint.ForwardHeaders,
                TenantIdQueryParam = endpoint.TenantIdQueryParam,
                TenantIdHeaderName = endpoint.TenantIdHeaderName,
                BatchType = endpoint.BatchType,
                BatchParamName = endpoint.BatchParamName,
                MaxConcurrentRequests = endpoint.MaxConcurrentRequests,
                Timeout = endpoint.Timeout,
                JsonRootPath = endpoint.JsonRootPath,
                PrimaryKeyField = endpoint.PrimaryKeyField,
                CompleteResponse = endpoint.CompleteResponse,
                Pagination = endpoint.Pagination
            };
        }

        return ratcheted with
        {
            Table = ratcheted.Table with
            {
                IsActive = existing.Table.IsActive || IsDeactivatedBySync(existing),
                DocumentationSource = ManagedDocumentationSource,
                Tags = incoming.Table.Tags,
                SourceMeta = incoming.Table.SourceMeta,
                HttpEndpoint = endpoint
            }
        };
    }

    private static bool AreEquivalent(TableMetadata existing, TableMetadata candidate)
    {
        var a = existing.Table;
        var b = candidate.Table;

        if (a.IsActive != b.IsActive ||
            (a.IsActive && IsDeactivatedBySync(existing)) ||
            !string.Equals(a.DisplayName, b.DisplayName, StringComparison.Ordinal) ||
            !string.Equals(a.Description, b.Description, StringComparison.Ordinal) ||
            !string.Equals(a.LongDescription, b.LongDescription, StringComparison.Ordinal))
        {
            return false;
        }

        if (!TagsEqual(a.Tags, b.Tags) || !EndpointsEqual(a.HttpEndpoint, b.HttpEndpoint))
        {
            return false;
        }

        if (!ColumnsEqual(existing.Columns, candidate.Columns))
        {
            return false;
        }

        return ClassificationsEqual(existing.ColumnClassifications, candidate.ColumnClassifications);
    }

    private static bool TagsEqual(IReadOnlyList<string>? left, IReadOnlyList<string>? right)
    {
        var l = left ?? Array.Empty<string>();
        var r = right ?? Array.Empty<string>();
        if (l.Count != r.Count)
        {
            return false;
        }

        var set = new HashSet<string>(l, StringComparer.OrdinalIgnoreCase);
        return r.All(set.Contains);
    }

    private static bool EndpointsEqual(HttpEndpointDescriptor? left, HttpEndpointDescriptor? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return string.Equals(left.Name, right.Name, StringComparison.Ordinal) &&
               string.Equals(left.BaseUrl, right.BaseUrl, StringComparison.Ordinal) &&
               string.Equals(left.PathTemplate, right.PathTemplate, StringComparison.Ordinal) &&
               string.Equals(left.Method, right.Method, StringComparison.OrdinalIgnoreCase) &&
               left.AuthMode == right.AuthMode &&
               string.Equals(left.ApiKeyHeaderName, right.ApiKeyHeaderName, StringComparison.Ordinal) &&
               string.Equals(left.ApiKeySecretName, right.ApiKeySecretName, StringComparison.Ordinal) &&
               Equals(left.OAuth2, right.OAuth2) &&
               Equals(left.Pagination, right.Pagination);
    }

    private static bool ColumnsEqual(IReadOnlyList<TableColumn> left, IReadOnlyList<TableColumn> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        var map = new Dictionary<string, TableColumn>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in left)
        {
            map[col.ColumnName] = col;
        }

        foreach (var col in right)
        {
            if (!map.TryGetValue(col.ColumnName, out var ex))
            {
                return false;
            }

            if (!string.Equals(ex.DataType, col.DataType, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(ex.Description, col.Description, StringComparison.Ordinal) ||
                !string.Equals(ex.LongDescription, col.LongDescription, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ClassificationsEqual(
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> left,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> right)
    {
        if (left.Count != right.Count)
        {
            return false;
        }

        foreach (var (key, list) in left)
        {
            if (!right.TryGetValue(key, out var other) || list.Count != other.Count)
            {
                return false;
            }
        }

        return true;
    }

    private Task AuditAsync(string eventType, HttpApiSyncRequest request, string decision, object details, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = eventType,
            TenantId = request.Caller?.Tenant ?? TenantId.Platform,
            ActorSid = request.Caller?.Sid ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = "catalog.apis.sync",
            Decision = decision,
            DetailsJson = JsonSerializer.Serialize(new
            {
                commit = request.Commit is { } c && CommitRegex().IsMatch(c) ? c : "invalid",
                files = request.Files?.Count ?? 0,
                detail = details
            }),
            OccurredAt = _time.GetUtcNow()
        }, ct);
}
