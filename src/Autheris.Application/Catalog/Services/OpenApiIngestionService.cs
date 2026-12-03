namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class OpenApiIngestionService : IOpenApiIngestionService
{
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly ILogger<OpenApiIngestionService> _logger;
    private readonly IOptions<GatewayOptions>? _options;
    private readonly IKeyVaultSecretProvider? _secretProvider;
    private readonly Autheris.Application.Catalog.ICatalogWriteScopeFactory? _catalogWriteScopes;

    public OpenApiIngestionService(
        ITableMetadataRepository metadataRepository,
        ILogger<OpenApiIngestionService> logger,
        IOptions<GatewayOptions>? options = null,
        IKeyVaultSecretProvider? secretProvider = null,
        Autheris.Application.Catalog.ICatalogWriteScopeFactory? catalogWriteScopeFactory = null)
    {
        _catalogWriteScopes = catalogWriteScopeFactory;
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _options = options;
        _secretProvider = secretProvider;
    }

    public async Task<OpenApiIngestionResult> IngestOpenApiStreamAsync(
        Stream stream,
        string domain = "external",
        string? defaultBaseUrl = null,
        CancellationToken ct = default)
    {
        return await IngestOpenApiStreamAsync(stream, domain, defaultBaseUrl, auth: null, dryRun: false, ct: ct).ConfigureAwait(false);
    }

    public async Task<OpenApiIngestionResult> IngestOpenApiStreamAsync(
        Stream stream,
        string domain,
        string? defaultBaseUrl,
        DatasourceAuthDto? auth,
        bool dryRun = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        using var reader = new StreamReader(stream);
        var json = await reader.ReadToEndAsync(ct).ConfigureAwait(false);
        return await IngestOpenApiJsonAsync(json, domain, defaultBaseUrl, auth, dryRun, ct).ConfigureAwait(false);
    }

    public async Task<OpenApiIngestionResult> IngestOpenApiJsonAsync(
        string openApiJson,
        string domain = "external",
        string? defaultBaseUrl = null,
        CancellationToken ct = default)
    {
        return await IngestOpenApiJsonAsync(openApiJson, domain, defaultBaseUrl, auth: null, dryRun: false, ct: ct).ConfigureAwait(false);
    }

    public async Task<OpenApiIngestionResult> IngestOpenApiJsonAsync(
        string openApiJson,
        string domain,
        string? defaultBaseUrl,
        DatasourceAuthDto? auth,
        bool dryRun = false,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(openApiJson);
        await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "openapi-ingestion");

        using var doc = JsonDocument.Parse(openApiJson);
        var root = doc.RootElement;

        var title = "External OpenAPI Service";
        if (root.TryGetProperty("info", out var info) && info.TryGetProperty("title", out var titleProp))
        {
            title = titleProp.GetString() ?? title;
        }

        var isSwagger2 = root.TryGetProperty("swagger", out var swProp) && swProp.GetString() == "2.0";

        var serverUrl = defaultBaseUrl ?? "https://api.external.service";
        if (root.TryGetProperty("servers", out var servers) && servers.ValueKind == JsonValueKind.Array)
        {
            var firstServer = servers.EnumerateArray().FirstOrDefault();
            if (firstServer.ValueKind == JsonValueKind.Object && firstServer.TryGetProperty("url", out var urlProp))
            {
                var candidate = urlProp.GetString();
                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    serverUrl = candidate;
                }
            }
        }
        else if (isSwagger2 && defaultBaseUrl == null)
        {
            // R-56: Swagger 2.0 host + basePath + schemes
            var host = root.TryGetProperty("host", out var hProp) ? hProp.GetString() : null;
            var basePath = (root.TryGetProperty("basePath", out var bpProp) ? bpProp.GetString() : null) ?? "";
            var scheme = "https";
            if (root.TryGetProperty("schemes", out var schemesProp) && schemesProp.ValueKind == JsonValueKind.Array)
            {
                var firstScheme = schemesProp.EnumerateArray().FirstOrDefault();
                if (firstScheme.ValueKind == JsonValueKind.String)
                {
                    scheme = firstScheme.GetString() ?? scheme;
                }
            }
            if (!string.IsNullOrWhiteSpace(host))
            {
                serverUrl = $"{scheme}://{host}{basePath.TrimEnd('/')}";
            }
        }

        // SG-11: Validate serverUrl against URI format and outbound egress security policy
        if (!Uri.TryCreate(serverUrl, UriKind.Absolute, out var parsedServerUri) ||
            (parsedServerUri.Scheme != Uri.UriSchemeHttp && parsedServerUri.Scheme != Uri.UriSchemeHttps))
        {
            return new OpenApiIngestionResult(
                Success: false,
                ServiceTitle: title,
                IngestedTablesCount: 0,
                IngestedColumnsCount: 0,
                IngestedTableNames: [],
                Warnings: [$"Invalid server URL '{serverUrl}'. Must be an absolute HTTP or HTTPS URL."]
            );
        }

        try
        {
            EgressUrlPolicy.ValidateStatic(parsedServerUri, isDev: false, enforceHttps: false);
        }
        catch (SecurityException ex)
        {
            return new OpenApiIngestionResult(
                Success: false,
                ServiceTitle: title,
                IngestedTablesCount: 0,
                IngestedColumnsCount: 0,
                IngestedTableNames: [],
                Warnings: [$"Server URL '{serverUrl}' violates outbound egress security policy: {ex.Message}"]
            );
        }

        var warnings = new List<string>();
        var ingestedTableNames = new List<string>();
        var skippedTableNames = new List<string>();
        var totalColumns = 0;

        // Path mapping cache and skipping write operations (R-56)
        var pathMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("paths", out var paths) && paths.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in paths.EnumerateObject())
            {
                var pathStr = p.Name;
                var segments = pathStr.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length > 0)
                {
                    var lastSegment = segments[^1];
                    pathMap[lastSegment] = pathStr;
                }

                // R-56: Non-GET methods are skipped
                if (p.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var op in p.Value.EnumerateObject())
                    {
                        var method = op.Name.ToUpperInvariant();
                        if (method is "POST" or "PUT" or "DELETE" or "PATCH")
                        {
                            skippedTableNames.Add($"{method} {pathStr}");
                        }
                    }
                }
            }
        }

        // Handle Auth and Secret Storage in IKeyVaultSecretProvider
        var effectiveAuthMode = HttpAuthMode.None;
        string? apiKeyHeaderName = null;
        string? apiKeySecretName = null;
        HttpOAuth2Config? oauth2Config = null;

        if (auth != null)
        {
            // A client-supplied SecretRef must lie inside the domain's datasource namespace.
            DatasourceSecretRefPolicy.ValidateClientRef(auth.SecretRef, DatasourceSecretRefPolicy.DomainPrefix(domain));

            if (string.Equals(auth.Type, "apiKey", StringComparison.OrdinalIgnoreCase))
            {
                effectiveAuthMode = HttpAuthMode.StaticApiKey;
                apiKeyHeaderName = auth.Name ?? "X-API-KEY";
                apiKeySecretName = auth.SecretRef ?? $"datasource:{domain}:apikey:{Guid.NewGuid():N}";

                if (!dryRun && !string.IsNullOrEmpty(auth.Value) && _secretProvider != null)
                {
                    DatasourceSecretRefPolicy.ThrowIfExists(_secretProvider, apiKeySecretName);
                    _secretProvider.SetSecret(apiKeySecretName, System.Text.Encoding.UTF8.GetBytes(auth.Value));
                }
            }
            else if (string.Equals(auth.Type, "http", StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(auth.Scheme, "bearer", StringComparison.OrdinalIgnoreCase))
            {
                effectiveAuthMode = HttpAuthMode.ClientCredentials;
                apiKeyHeaderName = "Authorization";
                apiKeySecretName = auth.SecretRef ?? $"datasource:{domain}:bearer:{Guid.NewGuid():N}";

                var secretVal = auth.Value ?? auth.ClientSecret;
                if (!dryRun && !string.IsNullOrEmpty(secretVal) && _secretProvider != null)
                {
                    DatasourceSecretRefPolicy.ThrowIfExists(_secretProvider, apiKeySecretName);
                    _secretProvider.SetSecret(apiKeySecretName, System.Text.Encoding.UTF8.GetBytes(secretVal));
                }
            }
            else if (string.Equals(auth.Type, "oauth2", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(auth.Type, "oauth2_client_credentials", StringComparison.OrdinalIgnoreCase))
            {
                var isOAuth2TokenAcquisition =
                    string.Equals(auth.Type, "oauth2_client_credentials", StringComparison.OrdinalIgnoreCase) ||
                    !string.IsNullOrWhiteSpace(auth.TokenUrl) ||
                    !string.IsNullOrWhiteSpace(auth.ClientId);

                if (isOAuth2TokenAcquisition)
                {
                    if (string.IsNullOrWhiteSpace(auth.TokenUrl) || string.IsNullOrWhiteSpace(auth.ClientId))
                    {
                        return new OpenApiIngestionResult(
                            Success: false,
                            ServiceTitle: title,
                            IngestedTablesCount: 0,
                            IngestedColumnsCount: 0,
                            IngestedTableNames: [],
                            Warnings: ["OAuth2 client credentials authentication requires both tokenUrl and clientId."],
                            ErrorMessage: "OAuth2 client credentials authentication requires both tokenUrl and clientId.");
                    }

                    try
                    {
                        Autheris.Application.Services.HttpOAuth2TokenUrlPolicy.ValidateStatic(
                            auth.TokenUrl,
                            serverUrl,
                            _options?.Value.Egress);
                    }
                    catch (SecurityException ex)
                    {
                        var scrubbed = SecretScrubber.Redact(ex.Message);
                        return new OpenApiIngestionResult(
                            Success: false,
                            ServiceTitle: title,
                            IngestedTablesCount: 0,
                            IngestedColumnsCount: 0,
                            IngestedTableNames: [],
                            Warnings: [$"OAuth2 tokenUrl violates outbound egress security policy: {scrubbed}"],
                            ErrorMessage: $"OAuth2 tokenUrl violates outbound egress security policy: {scrubbed}");
                    }

                    var clientAuthMethod = string.Equals(auth.Scheme, "client_secret_post", StringComparison.OrdinalIgnoreCase)
                        ? HttpOAuth2ClientAuthMethod.ClientSecretPost
                        : HttpOAuth2ClientAuthMethod.ClientSecretBasic;

                    effectiveAuthMode = HttpAuthMode.OAuth2ClientCredentials;
                    apiKeyHeaderName = "Authorization";
                    apiKeySecretName = auth.SecretRef ?? $"datasource:{domain}:oauth2:{Guid.NewGuid():N}";
                    oauth2Config = new HttpOAuth2Config(
                        TokenUrl: auth.TokenUrl.Trim(),
                        ClientId: auth.ClientId.Trim(),
                        Scope: string.IsNullOrWhiteSpace(auth.Scope) ? null : auth.Scope.Trim(),
                        ClientAuthMethod: clientAuthMethod);
                }
                else
                {
                    effectiveAuthMode = HttpAuthMode.ClientCredentials;
                    apiKeySecretName = auth.SecretRef ?? $"datasource:{domain}:oauth2:{Guid.NewGuid():N}";
                }

                var secretVal = auth.ClientSecret ?? auth.Value;
                if (!dryRun && !string.IsNullOrEmpty(secretVal) && _secretProvider != null)
                {
                    DatasourceSecretRefPolicy.ThrowIfExists(_secretProvider, apiKeySecretName);
                    _secretProvider.SetSecret(apiKeySecretName, System.Text.Encoding.UTF8.GetBytes(secretVal));
                }
            }
        }

        // Schemas resolution: OpenAPI 3 (components.schemas) or Swagger 2.0 (definitions)
        JsonElement schemasObj = default;
        bool schemasFound = false;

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

        if (schemasFound)
        {
            var pendingUpserts = new List<TableMetadata>();
            foreach (var schemaProp in schemasObj.EnumerateObject())
            {
                ct.ThrowIfCancellationRequested();

                var schemaName = schemaProp.Name;
                var schemaObj = schemaProp.Value;

                var schemaDesc = schemaObj.TryGetProperty("description", out var descProp) ? descProp.GetString() : null;
                var schemaLongDesc = schemaObj.TryGetProperty("x-long-description", out var longDescProp) ? longDescProp.GetString() : null;

                var columns = new List<TableColumn>();
                var flaggedColumns = new List<TableColumn>();

                if (schemaObj.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in props.EnumerateObject())
                    {
                        var colName = prop.Name;
                        var colVal = prop.Value;

                        var typeStr = colVal.TryGetProperty("type", out var tp) ? tp.GetString() ?? "string" : "string";
                        var formatStr = colVal.TryGetProperty("format", out var fp) ? fp.GetString() : null;
                        var colDesc = colVal.TryGetProperty("description", out var cdp) ? cdp.GetString() : null;
                        var colLongDesc = colVal.TryGetProperty("x-long-description", out var cldp) ? cldp.GetString() : null;
                        var flagged = colVal.TryGetProperty("x-sensitive", out var xSens) && xSens.GetBoolean();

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
                            ColumnName = colName,
                            DataType = effectiveType,
                            Description = colDesc,
                            LongDescription = colLongDesc,
                            DocumentationSource = "OpenApi",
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
                    warnings.Add($"Schema '{schemaName}' has no object properties. Skipped.");
                    continue;
                }

                // Path resolution
                var resolvedPath = pathMap.TryGetValue(schemaName, out var pMatch)
                    ? pMatch
                    : (pathMap.TryGetValue(schemaName + "s", out var plMatch) ? plMatch : $"/{schemaName.ToLowerInvariant()}");

                var tableName = schemaName.ToLowerInvariant();
                var tableId = new TableIdentifier(domain, "api", tableName);

                // SEC M-30 / SG-11: New tables are created with IsActive = false so they must be reviewed/activated.
                TableMetadata? existing;
                try
                {
                    existing = await _metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
                }
                catch (TableMetadataUnavailableException)
                {
                    // an unavailable table is never ingested as a new one (its stored masking rules would be lost).
                    warnings.Add($"Schema '{schemaName}': skipped, the stored metadata of table '{tableId}' is unavailable (invalid key or index definition).");
                    continue;
                }

                var effectiveColumns = columns;
                var isActive = false;

                if (existing != null)
                {
                    // SG-11: Do not allow new columns on existing tables (phantom-column protection)
                    var existingColNames = new HashSet<string>(existing.Columns.Select(c => c.ColumnName), StringComparer.OrdinalIgnoreCase);
                    effectiveColumns = columns.Where(c => existingColNames.Contains(c.ColumnName)).ToList();
                    var ignoredColsCount = columns.Count - effectiveColumns.Count;
                    if (ignoredColsCount > 0)
                    {
                        warnings.Add($"Schema '{schemaName}': {ignoredColsCount} new column(s) were ignored because adding columns to existing tables via OpenAPI ingestion is not permitted.");
                    }
                    isActive = existing.Table.IsActive;
                }

                var tableMetadata = new TableMetadata
                {
                    Identifier = tableId,
                    Table = new Table
                    {
                        SchemaName = "api",
                        TableName = tableName,
                        DisplayName = schemaName,
                        Description = schemaDesc,
                        LongDescription = schemaLongDesc,
                        DocumentationSource = "OpenApi",
                        DataSourceType = DataSourceType.HttpDeclarative,
                        IsActive = isActive,
                        HttpEndpoint = new HttpEndpointDescriptor
                        {
                            BaseUrl = serverUrl,
                            PathTemplate = resolvedPath,
                            Method = "GET",
                            AuthMode = effectiveAuthMode,
                            ApiKeyHeaderName = apiKeyHeaderName,
                            ApiKeySecretName = apiKeySecretName,
                            OAuth2 = oauth2Config
                        }
                    },
                    Columns = effectiveColumns,
                    ColumnClassifications = ClassificationMetadata.AssignPii(
                        flaggedColumns.Where(f => effectiveColumns.Contains(f)), "OPENAPI")
                };

                // Issue #94 (D-8): keys come only from x-autheris-primary-key / x-autheris-indexes; nothing is guessed.
                // The definition is validated against the columns that are actually ingested; an invalid one is dropped as a whole.
                tableMetadata = ApplyKeyExtensions(tableMetadata, schemaObj);

                // SEC M-30: an OpenAPI (re-)ingestion must never weaken governance of an existing table
                // (protection state, IsActive, column classifications, masking rules) nor re-route it
                // (DataSourceType / HttpEndpoint of existing tables are preserved).
                if (existing != null)
                {
                    if (existing.Table.DataSourceType != tableMetadata.Table.DataSourceType)
                    {
                        warnings.Add($"Schema '{schemaName}': skipped due to data source drift; existing table '{tableId}' has data source type '{existing.Table.DataSourceType}' and cannot be overwritten by OpenAPI ingestion.");
                        skippedTableNames.Add(tableName);
                        continue;
                    }

                    tableMetadata = CatalogGovernanceRatchet.Merge(tableMetadata, existing);
                    if (existing.Table.HttpEndpoint != null &&
                        !string.Equals(existing.Table.HttpEndpoint.BaseUrl, serverUrl, StringComparison.OrdinalIgnoreCase))
                    {
                        warnings.Add($"Schema '{schemaName}': existing endpoint of table '{tableId}' was kept; endpoint changes require an administrative update.");
                    }
                }

                if (!dryRun)
                {
                    pendingUpserts.Add(tableMetadata);
                }

                ingestedTableNames.Add(tableName);
                totalColumns += effectiveColumns.Count;
            }

            if (!dryRun && pendingUpserts.Count > 0)
            {
                await _metadataRepository.UpsertBatchWithFallbackAsync(pendingUpserts, ct).ConfigureAwait(false);
            }
        }
        else
        {
            warnings.Add("OpenAPI specification has no 'components.schemas' or 'definitions'.");
        }

        _logger.LogInformation("Ingested {Count} tables and {Cols} columns from OpenAPI spec '{Title}' (DryRun={DryRun}).",
            ingestedTableNames.Count, totalColumns, title, dryRun);

        return new OpenApiIngestionResult(
            Success: true,
            ServiceTitle: title,
            IngestedTablesCount: ingestedTableNames.Count,
            IngestedColumnsCount: totalColumns,
            IngestedTableNames: ingestedTableNames,
            Warnings: warnings,
            SkippedTableNames: skippedTableNames
        );
    }

    /// <summary>
    /// Reads <c>x-autheris-primary-key</c> (string array) and <c>x-autheris-indexes</c> (objects with name, columns, optional boolean unique).
    /// The caps are applied on the JSON lengths before anything is copied; a malformed extension drops the whole definition.
    /// </summary>
    private TableMetadata ApplyKeyExtensions(TableMetadata metadata, JsonElement schemaObj)
    {
        var hasKey = schemaObj.TryGetProperty("x-autheris-primary-key", out var keyElement);
        var hasIndexes = schemaObj.TryGetProperty("x-autheris-indexes", out var indexElement);
        if (!hasKey && !hasIndexes)
        {
            return metadata;
        }

        List<string>? primaryKey = null;
        List<KeyColumnDirection>? primaryKeyDirections = null;
        var indexes = new List<TableIndexDefinition>();
        var valid = true;

        if (hasKey)
        {
            valid = TryReadColumns(keyElement, out primaryKey);
        }

        // Issue #390: sibling extension; a directions list needs a declared key of the same length, anything else drops the whole definition.
        if (valid && schemaObj.TryGetProperty("x-autheris-primary-key-directions", out var keyDirectionsElement))
        {
            valid = hasKey && TryReadDirections(keyDirectionsElement, primaryKey!.Count, out primaryKeyDirections);
        }

        if (valid && hasIndexes)
        {
            if (indexElement.ValueKind != JsonValueKind.Array || indexElement.GetArrayLength() > TableKeyDefinitionValidator.MaxIndexesPerTable)
            {
                valid = false;
            }
            else
            {
                foreach (var item in indexElement.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object ||
                        !item.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String ||
                        !item.TryGetProperty("columns", out var columnsProp) || !TryReadColumns(columnsProp, out var indexColumns))
                    {
                        valid = false;
                        break;
                    }

                    var unique = false;
                    if (item.TryGetProperty("unique", out var uniqueProp))
                    {
                        if (uniqueProp.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                        {
                            valid = false;
                            break;
                        }

                        unique = uniqueProp.GetBoolean();
                    }

                    List<KeyColumnDirection>? indexDirections = null;
                    if (item.TryGetProperty("directions", out var directionsProp) && !TryReadDirections(directionsProp, indexColumns!.Count, out indexDirections))
                    {
                        valid = false;
                        break;
                    }

                    indexes.Add(new TableIndexDefinition(nameProp.GetString()!, indexColumns!, unique, KeyDirections.Canonical(indexDirections)));
                }
            }
        }

        if (!valid)
        {
            _logger.LogWarning(
                "OpenAPI schema of table {Table} declares a malformed key definition; the definition was dropped and the stored one kept.",
                metadata.Identifier);
            return metadata;
        }

        return CatalogKeyDefinitionImport.Apply(metadata, primaryKey, indexes, _logger, "OpenAPI", KeyDirections.Canonical(primaryKeyDirections));
    }

    /// <summary>A JSON array of exactly <paramref name="expectedCount"/> strings, each <c>ASC</c> or <c>DESC</c> (ignoring case); false for any other shape.</summary>
    private static bool TryReadDirections(JsonElement element, int expectedCount, out List<KeyColumnDirection>? directions)
    {
        directions = null;
        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() != expectedCount || expectedCount > TableKeyDefinitionValidator.MaxColumnsPerKey)
        {
            return false;
        }

        var result = new List<KeyColumnDirection>(expectedCount);
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || !KeyDirections.TryParse(item.GetString(), out var direction))
            {
                return false;
            }

            result.Add(direction);
        }

        directions = result;
        return true;
    }

    private static bool TryReadColumns(JsonElement element, out List<string>? columns)
    {
        columns = null;
        if (element.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var length = element.GetArrayLength();
        if (length is 0 or > TableKeyDefinitionValidator.MaxColumnsPerKey)
        {
            return false;
        }

        var result = new List<string>(length);
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
            {
                return false;
            }

            result.Add(item.GetString()!);
        }

        columns = result;
        return true;
    }
}
