namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

public sealed partial class ODataHandler : IODataHandler
{
    private const string GenericDenied = "Access denied.";

    /// <summary>
    /// O6: Upper bound for $skip. Larger offsets make the database read and discard that many filtered rows per page;
    /// clients page further with smaller result sets or (later) keyset-based next links.
    /// </summary>
    public const int MaxSkip = 100_000;

    /// <summary>O7: Retry-After for 503/504 responses (deadlock, failover, exhausted pool, statement timeout).</summary>
    private const int UnavailableRetryAfterSeconds = 5;
    private const int TimeoutRetryAfterSeconds = 5;

    /// <summary>The entity name index is keyed by the catalog version, so its longer lifetime only bounds memory, not staleness.</summary>
    private static readonly TimeSpan EntityNameIndexLifetime = TimeSpan.FromMinutes(10);

    // G3 / RR-L3: detailed denial and not-found messages are only returned in Development (fail-closed when unknown).
    private readonly bool _verboseErrors;

    private readonly ITableMetadataRepository _metadataRepo;
    private readonly IGatewayExecutionService _executionService;
    private readonly ILogger<ODataHandler> _logger;
    private readonly Microsoft.Extensions.Caching.Memory.IMemoryCache _memoryCache;
    private readonly Autheris.Application.Catalog.ICatalogVersionProvider _versionProvider;
    private readonly Autheris.Application.Tenancy.ITenantResolver _tenantResolver;
    private readonly Autheris.Application.DataSources.IDataSourceOptionsResolver _transportResolver;
    private readonly Autheris.Application.DataSources.IIngressTransportContext _ingress;
    private readonly IODataQueryPolicyEnforcer _policyEnforcer;
    private readonly Autheris.Application.Governance.Caching.GovernanceEpochProvider? _epochProvider;

    [ActivatorUtilitiesConstructor]
    public ODataHandler(
        ITableMetadataRepository metadataRepo,
        IGatewayExecutionService executionService,
        ILogger<ODataHandler> logger,
        Microsoft.Extensions.Hosting.IHostEnvironment environment,
        Microsoft.Extensions.Caching.Memory.IMemoryCache memoryCache,
        Autheris.Application.Catalog.ICatalogVersionProvider versionProvider,
        Autheris.Application.Tenancy.ITenantResolver tenantResolver,
        Autheris.Application.DataSources.IDataSourceOptionsResolver transportResolver,
        Autheris.Application.DataSources.IIngressTransportContext ingress,
        IODataQueryPolicyEnforcer policyEnforcer)
    {
        ArgumentNullException.ThrowIfNull(metadataRepo);
        ArgumentNullException.ThrowIfNull(executionService);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(memoryCache);
        ArgumentNullException.ThrowIfNull(versionProvider);
        ArgumentNullException.ThrowIfNull(tenantResolver);
        ArgumentNullException.ThrowIfNull(transportResolver);
        ArgumentNullException.ThrowIfNull(ingress);
        ArgumentNullException.ThrowIfNull(policyEnforcer);

        _metadataRepo = metadataRepo;
        _executionService = executionService;
        _logger = logger;
        _verboseErrors = string.Equals(environment.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase);
        _memoryCache = memoryCache;
        _versionProvider = versionProvider;
        _tenantResolver = tenantResolver;
        _transportResolver = transportResolver;
        _ingress = ingress;
        _policyEnforcer = policyEnforcer;
    }

    internal Autheris.Application.Governance.Caching.GovernanceEpochProvider? EpochProvider
    {
        get => _epochProvider;
        init => _epochProvider = value;
    }

    internal Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? ScopeGuard { get; init; }

    /// <summary>Gateway:RowLimits:OData: page size without $top and the ceiling of $top.</summary>
    internal Autheris.Domain.Options.ChannelRowLimitOptions RowLimits { get; init; } = new();

    /// <summary>Page size without $top when OData has no own value.</summary>
    internal const int DefaultPageRows = 100;

    /// <summary>Ceiling of $top when OData has no own value; a configured value of 0 or less also means this (never unbounded).</summary>
    internal const int DefaultMaxPageRows = 1000;

    /// <summary>The ceiling of $top: RowLimits:OData:MaxAllowedRows, at most <see cref="Autheris.Application.Sql.SqlRowLimit.HardMaxRows"/>.</summary>
    internal static int ResolveMaxTop(Autheris.Domain.Options.ChannelRowLimitOptions? limits) =>
        limits?.MaxAllowedRows is > 0 and var max
            ? (int)Math.Min(max, Autheris.Application.Sql.SqlRowLimit.HardMaxRows)
            : DefaultMaxPageRows;

    /// <summary>The page without $top: RowLimits:OData:DefaultMaxRows, never above <see cref="ResolveMaxTop"/>.</summary>
    internal static int ResolveDefaultTop(Autheris.Domain.Options.ChannelRowLimitOptions? limits) =>
        (int)Math.Min(limits?.DefaultMaxRows is > 0 and var rows ? rows : DefaultPageRows, ResolveMaxTop(limits));

    internal Autheris.Application.Common.Interfaces.IClientIpResolver? ClientIpResolver { get; init; }

    internal Func<string, TableFilterClause> ParseFilter { get; init; } = static filter => ODataFilterParser.Parse(filter);

    /// <summary>
    /// DT-A-7: the default tenant is the catalog owner and may see every active table as a candidate (each still passes the table access
    /// check); every other tenant only its domain and the shared <c>default</c> domain. An unresolved tenant (no claim, no default,
    /// invalid claim) has no candidates (fail closed).
    /// </summary>
    internal static bool IsExposableObjectKind(DiscoveryObjectKind kind) =>
        kind is not (DiscoveryObjectKind.MetricView or DiscoveryObjectKind.Procedure or DiscoveryObjectKind.SemanticModel);

    private List<Autheris.Domain.Model.TableMetadata> CandidateTablesFor(
        ClaimsPrincipal principal, IEnumerable<Autheris.Domain.Model.TableMetadata> allTables)
    {
        var resolution = Autheris.Application.Catalog.Services.CallerScopeResolver.ResolutionOf(
            principal, _tenantResolver.DefaultTenant);
        if (resolution.Tenant is not { } tenant || tenant.Value is null ||
            resolution.Outcome is Autheris.Domain.Tenancy.TenantResolutionOutcome.Invalid or Autheris.Domain.Tenancy.TenantResolutionOutcome.Unresolved)
        {
            return [];
        }

        var isOwner = _tenantResolver.IsDefaultTenant(tenant);
        // DT-SC-08: the owner's widening is physical metadata only; other tenants' virtual tables are never candidates (shared rule).
        // Issue #447: a source that does not allow the ingress transport is not a candidate (hidden, never an error);
        // no ingress leaves the list unfiltered. The cached documents are keyed by the filtered tables.
        var transport = _ingress.Current;
        return Autheris.Application.Services.CatalogVisibility.DropForeignVirtualTables(allTables, tenant)
            .Where(t => t.Table.IsActive &&
                        IsExposableObjectKind(t.Table.ObjectKind) &&
                        (isOwner ||
                         string.Equals(t.Identifier.Domain, tenant.Value, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(t.Identifier.Domain, "default", StringComparison.OrdinalIgnoreCase)) &&
                        Autheris.Application.DataSources.TransportDiscoveryFilter.IsVisible(_transportResolver, transport, t))
            .ToList();
    }

    public async Task<string> GetMetadataCsdlAsync(ClaimsPrincipal? principal = null, CancellationToken ct = default)
    {
        if (principal?.Identity?.IsAuthenticated == true &&
            ResolveCacheTenantId(principal, _tenantResolver.DefaultTenant) is { } tenantId)
        {
            var (tables, complete, version) = await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false);
            var metricSets = await GetMetricEntitySetsAsync(principal, tables, ct).ConfigureAwait(false);
            // EXT-01: Key by column visibility and keys shape hash rather than table identifiers alone
            var shapeHash = ComputeShapeHash(tables);
            var cacheKey = $"odata:csdl:{tenantId}:s{version.StructureVersion}:c{version.ContentVersion}:{shapeHash}{ComputeMetricShapeHash(metricSets)}";

            if (_memoryCache.TryGetValue(cacheKey, out string? cachedXml) && cachedXml != null)
            {
                return cachedXml;
            }

            var xml = ODataCsdlGenerator.GenerateMetadataXml(tables, metricSets);
            if (complete)
            {
                SetCache(cacheKey, xml, xml.Length * 2L);
            }

            return xml;
        }

        var directTables = await GetAuthorizedTablesAsync(principal, ct).ConfigureAwait(false);
        return ODataCsdlGenerator.GenerateMetadataXml(directTables);
    }

    public async Task<object> GetServiceDocumentAsync(string serviceRootUrl, ClaimsPrincipal? principal = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceRootUrl);
        if (principal?.Identity?.IsAuthenticated == true &&
            ResolveCacheTenantId(principal, _tenantResolver.DefaultTenant) is { } tenantId)
        {
            var (tables, complete, version) = await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false);
            var metricSets = await GetMetricEntitySetsAsync(principal, tables, ct).ConfigureAwait(false);
            var visibilityHash = Autheris.Application.Catalog.Search.CatalogVisibleBitSet.ComputeSha256(tables.Select(t => t.Identifier));
            var cacheKey = $"odata:servicedoc:{tenantId}:s{version.StructureVersion}:c{version.ContentVersion}:{visibilityHash}{ComputeMetricShapeHash(metricSets)}:{serviceRootUrl}";

            if (_memoryCache.TryGetValue(cacheKey, out object? cachedDoc) && cachedDoc != null)
            {
                return cachedDoc;
            }

            var doc = ODataResponseFormatter.FormatServiceDocument(serviceRootUrl, tables, metricSets);
            if (complete)
            {
                SetCache(cacheKey, doc, 1024L + tables.Count * 256L + serviceRootUrl.Length * 2L);
            }

            return doc;
        }

        var directTables = await GetAuthorizedTablesAsync(principal, ct).ConfigureAwait(false);
        return ODataResponseFormatter.FormatServiceDocument(serviceRootUrl, directTables);
    }

    private async Task<IReadOnlyList<Autheris.Domain.Model.TableMetadata>> GetAuthorizedTablesAsync(ClaimsPrincipal? principal, CancellationToken ct)
        => (await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false)).Tables;

    /// <summary>
    /// The shared L1 cache has a SizeLimit, so every entry must declare a Size. Sizes are rough byte estimates.
    /// </summary>
    private void SetCache(string key, object value, long size) =>
        _memoryCache.Set(key, value, new MemoryCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(15),
            Size = Math.Max(1, size)
        });

    private static long EstimateTablesSize(IReadOnlyList<Autheris.Domain.Model.TableMetadata> tables)
    {
        long size = 256;
        foreach (var t in tables)
        {
            size += 512 + t.Columns.Count * 128L;
        }

        return size;
    }

    private static string ComputeShapeHash(IReadOnlyList<Autheris.Domain.Model.TableMetadata> tables)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        using var ms = new MemoryStream();
        using var writer = new StreamWriter(ms, new System.Text.UTF8Encoding(false));

        var sortedTables = tables.OrderBy(t => t.Identifier.ToString(), StringComparer.Ordinal).ToList();
        foreach (var t in sortedTables)
        {
            writer.Write(t.Identifier.ToString());
            writer.Write('\0');

            foreach (var col in t.Columns)
            {
                writer.Write(col.ColumnName);
                writer.Write('\0');
            }

            foreach (var pk in t.PrimaryKeyColumns)
            {
                writer.Write(pk);
                writer.Write('\0');
            }

            foreach (var idx in t.Indexes)
            {
                foreach (var idxCol in idx.Columns)
                {
                    writer.Write(idxCol);
                    writer.Write('\0');
                }
            }

            writer.Write('\n');
        }

        writer.Flush();
        ms.Position = 0;
        var hashBytes = sha.ComputeHash(ms);
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    private static string? ResolveCacheTenantId(ClaimsPrincipal principal, TenantId? defaultTenant)
    {
        var resolution = Autheris.Application.Catalog.Services.CallerScopeResolver.ResolutionOf(principal, defaultTenant);
        return resolution.Outcome is Autheris.Domain.Tenancy.TenantResolutionOutcome.FromClaim
                or Autheris.Domain.Tenancy.TenantResolutionOutcome.FromRealm
                or Autheris.Domain.Tenancy.TenantResolutionOutcome.DefaultAssigned &&
            resolution.Tenant is { Value: not null } tenant
            ? tenant.Value
            : null;
    }

    /// <summary>
    /// EXT-02: the access decision depends on the whole principal, so the key is a fingerprint of tenant, SID, group SIDs, roles and
    /// token scopes (not the SID alone). A principal without a SID is never cached (no shared "empty SID" key).
    /// </summary>
    internal static string? BuildAuthorizedTablesCacheKey(ClaimsPrincipal principal) =>
        BuildAuthorizedTablesCacheKey(principal, defaultTenant: null);

    private static string? BuildAuthorizedTablesCacheKey(ClaimsPrincipal principal, TenantId? defaultTenant)
    {
        var sid = principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(sid))
        {
            return null;
        }

        var tenantId = ResolveCacheTenantId(principal, defaultTenant);
        if (tenantId is null)
        {
            return null;
        }

        var groups = string.Join(',', principal.GetGroupSids().Select(g => g.Value).OrderBy(x => x, StringComparer.Ordinal));
        var roles = string.Join(',', principal.GetUserRoles().OrderBy(x => x, StringComparer.Ordinal));
        var scopes = string.Join(',', Autheris.Domain.Security.TokenAccessScope.GetScopeSet(principal.Claims).OrderBy(x => x, StringComparer.Ordinal));
        var fingerprint = $"{tenantId}\n{sid}\ng:{groups}\nr:{roles}\ns:{scopes}";
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(fingerprint))).ToLowerInvariant();
        return $"odata:tables:{tenantId}:{hash}";
    }

    /// <summary>
    /// The authorized-tables entry also depends on the transports the sources allow (they hide tables), so the key carries the
    /// generation of the options resolver: a reload that newly denies a source starts a fresh entry (Issue #447).
    /// </summary>
    private string? AuthorizedTablesCacheKey(ClaimsPrincipal principal, Autheris.Application.Catalog.CatalogVersion version, long governanceEpoch) =>
        BuildAuthorizedTablesCacheKey(principal, _tenantResolver.DefaultTenant) is { } key
            ? $"{key}:g{_transportResolver.Generation}:s{version.StructureVersion}:c{version.ContentVersion}:e{governanceEpoch}"
            : null;

    private async Task<(AuthorizedTableSet Tables, bool Complete, Autheris.Application.Catalog.CatalogVersion Version)> GetAuthorizedTablesCoreAsync(ClaimsPrincipal? principal, CancellationToken ct)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return (AuthorizedTableSet.None, true, default);
        }

        var version = await _versionProvider.GetCatalogVersionAsync(ct).ConfigureAwait(false);
        long governanceEpoch = 0;
        if (_epochProvider is not null &&
            ResolveCacheTenantId(principal, _tenantResolver.DefaultTenant) is { } rawTenant &&
            TenantId.TryParse(rawTenant, out var epochTenant))
        {
            governanceEpoch = await _epochProvider.GetEpochAsync(epochTenant, ct).ConfigureAwait(false);
        }

        var cacheKey = AuthorizedTablesCacheKey(principal, version, governanceEpoch);
        if (cacheKey != null && _memoryCache.TryGetValue(cacheKey, out AuthorizedTableSet? cached) && cached != null)
        {
            return (cached, true, version);
        }

        var complete = true;
        var allTables = await CatalogTablePageReader.ReadAllAsync(
            _metadataRepo,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        var candidateTables = CandidateTablesFor(principal, allTables);

        var authorizedTables = new List<Autheris.Domain.Model.TableMetadata>();
        foreach (var tableMeta in candidateTables)
        {
            var (visible, decided) = await AuthorizeForMetadataAsync(principal, tableMeta, ct).ConfigureAwait(false);
            complete &= decided;
            if (visible is not null)
            {
                authorizedTables.Add(visible);
            }
        }

        var authorized = new AuthorizedTableSet(authorizedTables);
        if (complete && cacheKey != null)
        {
            SetCache(cacheKey, authorized, EstimateTablesSize(authorizedTables));
        }

        return (authorized, complete, version);
    }

    /// <summary>
    /// The metadata view of one candidate table for <paramref name="principal"/>: the table restricted to its visible columns, or
    /// <c>null</c> when it is denied, has no visible column, or cannot be decided. <c>Decided</c> is false when the decision was missing
    /// or failed (fail closed: the table is omitted).
    /// </summary>
    private async Task<(Autheris.Domain.Model.TableMetadata? Visible, bool Decided)> AuthorizeForMetadataAsync(
        ClaimsPrincipal principal, Autheris.Domain.Model.TableMetadata tableMeta, CancellationToken ct)
    {
        try
        {
            TableAccessDecision? decision = await _policyEnforcer.EnforceAsync(principal, tableMeta, requestedColumns: null, ct).ConfigureAwait(false);

            // SR-M-16: fail closed. A null decision is treated as deny.
            if (decision == null)
            {
                _logger.LogWarning("Access check for table {Table} returned no decision during OData metadata generation; table omitted.", tableMeta.Identifier);
                return (null, false);
            }

            if (!decision.IsAllowed)
            {
                return (null, true);
            }

            // SEC EX-05: filter columns based on caller's effective permissions (omit Deny columns).
            var allowedColumns = tableMeta.Columns
                .Where(c => decision.GetEffectiveColumnAccess(c.ColumnName, tableMeta) != ColumnAccessLevel.Deny).ToList();

            if (allowedColumns.Count == 0 && tableMeta.Columns.Count > 0)
            {
                return (null, true);
            }

            // SD-4: keys, indexes and Meta marker keys that touch a hidden column are dropped as a whole.
            return (Autheris.Application.DataSources.Services.TableKeyVisibility.Restrict(tableMeta, allowedColumns), true);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // SR-M-16: fail closed - table is omitted and the (partial) result is not cached.
            _logger.LogWarning(ex, "Failed to check access for table {Table} during OData metadata generation; table omitted.", tableMeta.Identifier);
            return (null, false);
        }
    }

    /// <summary>
    /// The entity set name <c>$metadata</c> shows <paramref name="principal"/> for <paramref name="table"/>, for <c>@odata.context</c>.
    /// A table whose name never depends on another catalog table keeps its base name without further work. For a table that shares a
    /// candidate name with other tables, the name is computed over the members of that group the caller passes the metadata rules for,
    /// which gives the same name as the full authorized set without reading the catalog per query.
    /// </summary>
    private async Task<string> EntitySetNameForAsync(ClaimsPrincipal? principal, TableIdentifier table, CancellationToken ct)
    {
        var baseName = ODataEntityNames.BaseName(table);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return baseName;
        }

        ODataEntityNameIndex index;
        try
        {
            index = await GetEntityNameIndexAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not build the OData entity name index; the context of {Table} uses its base name.", table);
            return baseName;
        }

        if (!index.TryGetGroup(table, out var group))
        {
            return baseName;
        }

        // Group members the caller can never see (another tenant's domain, a foreign virtual table, a hidden transport) are dropped
        // before any decision, so they cost no decision call: a table left alone among the candidates keeps its base name.
        var candidates = CandidateTablesFor(principal, group);
        if (candidates.Count < 2)
        {
            return baseName;
        }

        var visible = new List<Autheris.Domain.Model.TableMetadata>(candidates.Count);
        foreach (var member in candidates)
        {
            if ((await AuthorizeForMetadataAsync(principal, member, ct).ConfigureAwait(false)).Visible is { } allowed)
            {
                visible.Add(allowed);
            }
        }

        return ODataEntityNames.For(visible).NameOf(table) ?? baseName;
    }

    /// <summary>
    /// The principal-independent entity name index of the current catalog version. One catalog read per catalog version serves every
    /// caller; a cold entry is rebuilt with the same content, so the names never depend on the cache state.
    /// </summary>
    private async Task<ODataEntityNameIndex> GetEntityNameIndexAsync(CancellationToken ct)
    {
        var version = await _versionProvider.GetCatalogVersionAsync(ct).ConfigureAwait(false);
        var cacheKey = $"odata:names:s{version.StructureVersion}:c{version.ContentVersion}";
        if (_memoryCache.TryGetValue(cacheKey, out ODataEntityNameIndex? cached) && cached != null)
        {
            return cached;
        }

        var allTables = await CatalogTablePageReader.ReadAllAsync(
            _metadataRepo,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        var index = ODataEntityNameIndex.For(allTables);
        _memoryCache.Set(cacheKey, index, new MemoryCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = EntityNameIndexLifetime,
            Size = 256L + index.GroupedTableCount * 1024L
        });

        return index;
    }

    /// <summary>
    /// Resolves a flat entity set name through the caller's authorized table set (the cached set <c>$metadata</c> is built from, so the
    /// candidate rules, the access check and the collision suffixes are the same). No catalog read happens while the set is cached.
    /// </summary>
    public async Task<TableIdentifier?> ResolveEntitySetAsync(ClaimsPrincipal? principal, string entitySetName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entitySetName))
        {
            return null;
        }

        var (tables, _, _) = await GetAuthorizedTablesCoreAsync(principal, ct).ConfigureAwait(false);
        return tables.Names.TryResolve(entitySetName, out var table) ? table : null;
    }

    /// <summary>The authorized tables of one principal with their entity names, built once per cache entry.</summary>
    private sealed class AuthorizedTableSet(IReadOnlyList<Autheris.Domain.Model.TableMetadata> tables)
        : System.Collections.ObjectModel.ReadOnlyCollection<Autheris.Domain.Model.TableMetadata>(tables is IList<Autheris.Domain.Model.TableMetadata> list ? list : tables.ToList())
    {
        public static readonly AuthorizedTableSet None = new([]);

        private ODataEntityNames? _names;

        public ODataEntityNames Names => _names ??= ODataEntityNames.For(this);

        /// <summary>The caller's metric entity sets for one manifest version (lives as long as this cached set).</summary>
        public CachedMetricSets? MetricSets { get; set; }
    }

    public Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyDictionary<string, string[]>? headers,
        string? orderBy = null,
        CancellationToken ct = default) =>
        ExecuteEntitySetQueryAsync(principal, serviceRootUrl, table, top, skip, select, includeCount, headers, orderBy, filter: null, ct);

    public async Task<ODataQueryResult> ExecuteEntitySetQueryAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyDictionary<string, string[]>? headers,
        string? orderBy,
        string? filter,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceRootUrl);

        if (top.HasValue && top.Value < 0)
        {
            return new ODataQueryResult(
                Success: false,
                StatusCode: 400,
                Payload: ODataResponseFormatter.FormatErrorResponse("InvalidQueryOption", "The query parameter '$top' must be a non-negative integer."),
                ErrorCode: "InvalidQueryOption",
                ErrorMessage: "The query parameter '$top' must be a non-negative integer."
            );
        }

        if (skip.HasValue && skip.Value < 0)
        {
            return new ODataQueryResult(
                Success: false,
                StatusCode: 400,
                Payload: ODataResponseFormatter.FormatErrorResponse("InvalidQueryOption", "The query parameter '$skip' must be a non-negative integer."),
                ErrorCode: "InvalidQueryOption",
                ErrorMessage: "The query parameter '$skip' must be a non-negative integer."
            );
        }

        if (skip.HasValue && skip.Value > MaxSkip)
        {
            return Error(400, "InvalidQueryOption", $"The query parameter '$skip' must not exceed {MaxSkip}.");
        }

        // 4a.3: $orderby is a comma separated list of "property [asc|desc]".
        IReadOnlyList<TableOrderBy>? orderByColumns = null;
        if (orderBy != null)
        {
            if (!TryParseOrderBy(orderBy, out var parsedOrder, out var orderError))
            {
                return Error(400, "InvalidQueryOption", orderError);
            }

            orderByColumns = parsedOrder;
        }

        // Befund 2.1: $filter pushdown parser with Zero-Trust tracking
        TableFilterClause? filterClause = null;
        if (!string.IsNullOrWhiteSpace(filter))
        {
            try
            {
                filterClause = ParseFilter(filter);
            }
            catch (Autheris.Domain.Exceptions.GatewayInvalidQueryException)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Invalid OData $filter expression for {Table}.", table);
                return Error(400, "InvalidQueryOption", "Invalid $filter expression.");
            }
        }

        // Gateway:RowLimits:OData bounds the page (default 100 without $top, $top at most 1000 unless configured).
        // EXT-19: $top=0 is the standard count probe and returns no rows.
        var effectiveTop = top.HasValue ? Math.Clamp(top.Value, 0, ResolveMaxTop(RowLimits)) : ResolveDefaultTop(RowLimits);
        // the page the client asked for; a server cap (row limit or scope) below it is reported as truncation.
        var requestedTop = top ?? effectiveTop;
        var effectiveSkip = skip.HasValue ? Math.Max(0, skip.Value) : 0;

        IReadOnlyList<string>? requestedFields = null;
        if (select != null)
        {
            if (string.IsNullOrWhiteSpace(select))
            {
                return Error(400, "InvalidQueryOption", "The query parameter '$select' must specify at least one property.");
            }
            var fields = select.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (fields.Length == 0)
            {
                return Error(400, "InvalidQueryOption", "The query parameter '$select' must specify at least one property.");
            }
            foreach (var field in fields)
            {
                if (!SqlIdentifierGuard.IsValidIdentifier(field, maxLength: null))
                {
                    return new ODataQueryResult(
                        Success: false,
                        StatusCode: 400,
                        Payload: ODataResponseFormatter.FormatErrorResponse("InvalidQueryOption", $"The column '{field}' in '$select' contains invalid characters."),
                        ErrorCode: "InvalidQueryOption",
                        ErrorMessage: $"The column '{field}' in '$select' contains invalid characters."
                    );
                }
            }
            requestedFields = fields;
        }

        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = [];
        TableAccessDecision decision = null!;
        long? totalCount = null;
        var unordered = false;

        try
        {
            var guard = ScopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
            var earlyResult = await guard.RunAsync(principal, apiKey: null, Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(ClientIpResolver), async (lease, scopedCt) =>
            {
                var scopedTop = effectiveTop > 0 ? Math.Clamp(lease.ClampRows(effectiveTop), 1, effectiveTop) : 0;
                var tableMeta = await _metadataRepo.GetTableMetadataAsync(table, scopedCt).ConfigureAwait(false);
                if (tableMeta != null && !IsExposableObjectKind(tableMeta.Table.ObjectKind))
                {
                    _logger.LogWarning("OData query for {Table} refused: object kind {ObjectKind} is not queryable over OData.", table, tableMeta.Table.ObjectKind);
                    var message = _verboseErrors ? $"Dataset '{table}' is not queryable over OData." : GenericDenied;
                    return new ODataQueryResult(
                        Success: false,
                        StatusCode: 403,
                        Payload: ODataResponseFormatter.FormatErrorResponse("ACCESS_DENIED", message),
                        ErrorCode: "ACCESS_DENIED",
                        ErrorMessage: message);
                }

                // O5 / 4a.3 / 2.1: $count is the total under the same row filter and $filter, counted by the data source in the same statement
                // context; a source that cannot count answers 501, never the number of rows on the page.
                var page = await _executionService.ExecuteTablePageAsync(
                    principal,
                    table,
                    new TablePageRequest(
                        First: scopedTop + 1,
                        After: effectiveSkip,
                        RequestedFields: requestedFields,
                        OrderBy: orderByColumns,
                        Filter: filterClause,
                        IncludeTotalCount: includeCount,
                        RequestHeaders: headers,
                        IncludeProbeRow: true),
                    scopedCt).ConfigureAwait(false);
                (rows, decision, totalCount) = (page.Rows, page.Decision, page.TotalCount);
                unordered = page.Unordered;
                effectiveTop = scopedTop;
                if (includeCount && totalCount == null && decision.IsAllowed)
                {
                    return Error(501, "NotImplemented", "The total row count cannot be determined for this data source.");
                }

                return (ODataQueryResult?)null;
            }, ct).ConfigureAwait(false);
            if (earlyResult is not null)
            {
                return earlyResult;
            }
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException scEx)
        {
            _logger.LogWarning("OData query for {Table} throttled by scope concurrency limit.", table);
            return Error(429, "SCOPE_CONCURRENCY_EXCEEDED", "Too many concurrent queries are active for this client scope. Retry later.", scEx.RetryAfterSeconds);
        }
        catch (Exception ex) when (ct.IsCancellationRequested)
        {
            // O8: the client went away; SqlClient reports the cancelled command as SqlException, not as cancellation.
            _logger.LogInformation("OData query for {Table} cancelled by the client ({ExceptionType}).", table, ex.GetType().Name);
            return Error(499, ODataErrorCodes.ClientClosedRequest, ODataErrorCodes.FixedMessage(ODataErrorCodes.ClientClosedRequest)!);
        }
        catch (Autheris.Domain.Exceptions.GatewayInvalidQueryException iqEx)
        {
            // The executor text names properties, columns and tables (an existence oracle); it stays in the log.
            _logger.LogWarning("OData query for {Table} rejected: {Message}", table, iqEx.Message);
            return Error(400, ODataErrorCodes.InvalidQueryOption, ODataErrorCodes.InvalidQueryMessage);
        }
        catch (Autheris.Domain.Exceptions.GatewayThrottledException thEx)
        {
            _logger.LogWarning("OData query for {Table} throttled (too many concurrent reads).", table);
            return Error(429, ODataErrorCodes.TooManyRequests, ODataErrorCodes.TooManyRequestsMessage, thEx.RetryAfterSeconds);
        }
        catch (Autheris.Domain.Exceptions.GatewayNotImplementedException niEx)
        {
            _logger.LogWarning("OData query for {Table} uses an unsupported option: {Message}", table, niEx.Message);
            return Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage);
        }
        catch (Autheris.Domain.Exceptions.GatewayUnsupportedColumnTypeException utEx)
        {
            // The exception names the column and its native type (backend fingerprint); both stay in the log.
            _logger.LogWarning(utEx, "OData query for {Table} hit an unsupported column type.", table);
            return Error(501, ODataErrorCodes.UnsupportedColumnType, ODataErrorCodes.UnsupportedColumnTypeMessage);
        }
        catch (Autheris.Domain.Exceptions.GatewaySecurityException sizeEx) when (sizeEx.ErrorCode == "RESPONSE_TOO_LARGE")
        {
            // O11: a size limit is not an access decision; tell the client how to narrow the request.
            _logger.LogWarning("OData query for {Table} exceeded the response size limit.", table);
            return Error(400, ODataErrorCodes.ResponseTooLarge, ODataErrorCodes.FixedMessage(ODataErrorCodes.ResponseTooLarge)!);
        }
        catch (Autheris.Domain.Exceptions.TableNotFoundException nfEx)
        {
            _logger.LogWarning("OData query for {Table} not found: {Message}", table, nfEx.Message);
            if (!_verboseErrors)
            {
                // Same answer as for a denied table: no existence oracle.
                return new ODataQueryResult(
                    Success: false,
                    StatusCode: 403,
                    Payload: ODataResponseFormatter.FormatErrorResponse("ACCESS_DENIED", GenericDenied),
                    ErrorCode: "ACCESS_DENIED",
                    ErrorMessage: GenericDenied
                );
            }

            return new ODataQueryResult(
                Success: false,
                StatusCode: 404,
                Payload: ODataResponseFormatter.FormatErrorResponse("NOT_FOUND", nfEx.Message),
                ErrorCode: "NOT_FOUND",
                ErrorMessage: nfEx.Message
            );
        }
        catch (Autheris.Domain.Exceptions.GatewayUnauthorizedException unEx)
        {
            _logger.LogWarning("OData query for {Table} unauthorized: {Message}", table, unEx.Message);
            return new ODataQueryResult(
                Success: false,
                StatusCode: 401,
                Payload: ODataResponseFormatter.FormatErrorResponse("UNAUTHORIZED", ODataErrorCodes.UnauthorizedMessage),
                ErrorCode: "UNAUTHORIZED",
                ErrorMessage: ODataErrorCodes.UnauthorizedMessage
            );
        }
        catch (Autheris.Domain.Exceptions.TransportNotAllowedException)
        {
            // Issue #447: stable code and fixed text, also in verbose mode (no source name, no sub-reason).
            _logger.LogWarning("OData query for {Table} refused: the data source does not allow this transport.", table);
            const string transportDenied = "Access to the data source is not allowed over this transport.";
            return new ODataQueryResult(
                Success: false,
                StatusCode: 403,
                Payload: ODataResponseFormatter.FormatErrorResponse(Autheris.Domain.Exceptions.TransportNotAllowedException.Code, transportDenied),
                ErrorCode: Autheris.Domain.Exceptions.TransportNotAllowedException.Code,
                ErrorMessage: transportDenied
            );
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUp)
        {
            _logger.LogInformation("OData query for {Table} requires HitL step-up approval (TicketId={TicketId}).", table, stepUp.TicketId);
            return new ODataQueryResult(
                Success: false,
                StatusCode: 403,
                Payload: ODataResponseFormatter.FormatErrorResponse(
                    Autheris.Domain.Exceptions.HitLStepUpRequiredException.Code,
                    Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage,
                    stepUp.TicketId),
                ErrorCode: Autheris.Domain.Exceptions.HitLStepUpRequiredException.Code,
                ErrorMessage: Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage
            );
        }
        catch (Autheris.Domain.Exceptions.GatewaySecurityException secEx)
        {
            _logger.LogWarning("OData query for {Table} forbidden: {Message}", table, secEx.Message);
            var secMessage = _verboseErrors ? secEx.Message : GenericDenied;
            return new ODataQueryResult(
                Success: false,
                StatusCode: 403,
                Payload: ODataResponseFormatter.FormatErrorResponse("ACCESS_DENIED", secMessage),
                ErrorCode: "ACCESS_DENIED",
                ErrorMessage: secMessage
            );
        }
        catch (Exception ex) when (DataAccessErrorClassifier.Classify(ex) == DataAccessErrorKind.Timeout)
        {
            _logger.LogWarning(ex, "OData query for {Table} timed out.", table);
            return Error(504, ODataErrorCodes.ExecutionTimeout, ODataErrorCodes.FixedMessage(ODataErrorCodes.ExecutionTimeout)!, TimeoutRetryAfterSeconds);
        }
        catch (Exception ex) when (DataAccessErrorClassifier.Classify(ex) == DataAccessErrorKind.Unavailable)
        {
            // O7: deadlock, failover, exhausted pool: retryable, and the database error text stays in the log.
            _logger.LogWarning(ex, "OData query for {Table} failed with a transient data source error.", table);
            return Error(503, ODataErrorCodes.ServiceUnavailable, ODataErrorCodes.FixedMessage(ODataErrorCodes.ServiceUnavailable)!, UnavailableRetryAfterSeconds);
        }
        catch (Exception ex) when (Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped))
        {
            _logger.LogWarning("OData query for {Table} rejected by SQL compiler or policy: {Code}", table, mapped.Code);
            Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.RecordOutcome(mapped);
            return new ODataQueryResult(
                Success: false,
                StatusCode: mapped.Status,
                Payload: ODataResponseFormatter.FormatErrorResponse(mapped.Code, mapped.Title),
                ErrorCode: mapped.Code,
                ErrorMessage: mapped.Title
            );
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "OData query for {Table} failed unexpectedly.", table);
            var msg = _verboseErrors ? ex.Message : "The data access request could not be processed. Contact support.";
            return new ODataQueryResult(
                Success: false,
                StatusCode: 500,
                Payload: ODataResponseFormatter.FormatErrorResponse("INTERNAL_ERROR", msg),
                ErrorCode: "INTERNAL_ERROR",
                ErrorMessage: msg
            );
        }

        if (!decision.IsAllowed)
        {
            var reasons = decision.DeniedReasons.Count > 0 ? string.Join("; ", decision.DeniedReasons) : "Access denied by gateway governance policy.";
            _logger.LogWarning("OData query for {Table} denied: {Reasons}", table, reasons);

            var clientReasons = _verboseErrors ? reasons : GenericDenied;
            return new ODataQueryResult(
                Success: false,
                StatusCode: 403,
                Payload: ODataResponseFormatter.FormatErrorResponse("ACCESS_DENIED", clientReasons),
                ErrorCode: "ACCESS_DENIED",
                ErrorMessage: clientReasons
            );
        }

        string? nextLink = null;
        if (unordered && effectiveTop > 0 && rows.Count > effectiveTop)
        {
            // Issue #94 (D-10): without an orderable clear column the pages cannot be positioned deterministically. Refuse
            // instead of returning a page that the next one may duplicate or skip. The text names no column.
            return Error(400, "InvalidQueryOption", Autheris.Application.DataSources.Services.GovernedTableReadPlanner.NoOrderableColumnMessage);
        }

        if (effectiveTop == 0)
        {
            rows = [];
        }
        else if (rows.Count > effectiveTop)
        {
            nextLink = BuildNextLink(serviceRootUrl, table, effectiveSkip + effectiveTop, top, select, orderBy, filter, includeCount);
            rows = rows.Take(effectiveTop).ToList();
        }

        // @odata.context names the entity set exactly as $metadata does for this caller (collision suffixes included).
        var entitySetName = await EntitySetNameForAsync(principal, table, ct).ConfigureAwait(false);
        var payload = ODataResponseFormatter.FormatEntitySetResponse(serviceRootUrl, table, rows, totalCount, nextLink, entitySetName);

        return new ODataQueryResult(
            Success: true,
            StatusCode: 200,
            Payload: payload,
            Truncated: nextLink != null && effectiveTop < requestedTop
        );
    }

    private static string BuildNextLink(string serviceRootUrl, TableIdentifier table, int nextSkip, int? top, string? select, string? orderBy, string? filter, bool includeCount)
    {
        var cleanRoot = serviceRootUrl.TrimEnd('/');
        var sb = new System.Text.StringBuilder();
        // Every path segment is escaped, so a name with '/', '?' or '#' cannot alter the link structure.
        sb.Append(cleanRoot).Append('/')
          .Append(Uri.EscapeDataString(table.Domain)).Append('/')
          .Append(Uri.EscapeDataString(table.Schema)).Append('/')
          .Append(Uri.EscapeDataString(table.TableName));
        sb.Append("?$skip=").Append(nextSkip);
        if (top.HasValue)
        {
            sb.Append("&$top=").Append(top.Value);
        }
        if (!string.IsNullOrWhiteSpace(filter))
        {
            sb.Append("&$filter=").Append(Uri.EscapeDataString(filter));
        }
        if (!string.IsNullOrWhiteSpace(select))
        {
            sb.Append("&$select=").Append(Uri.EscapeDataString(select));
        }
        if (!string.IsNullOrWhiteSpace(orderBy))
        {
            sb.Append("&$orderby=").Append(Uri.EscapeDataString(orderBy));
        }
        if (includeCount)
        {
            sb.Append("&$count=true");
        }
        return sb.ToString();
    }

    /// <summary>
    /// 4a.3: parses "$orderby=a desc, b" into columns with direction. Only simple property names (no paths,
    /// functions or expressions), each property at most once.
    /// </summary>
    internal static bool TryParseOrderBy(string orderBy, out IReadOnlyList<TableOrderBy> columns, out string error)
    {
        columns = Array.Empty<TableOrderBy>();
        error = string.Empty;
        var items = orderBy.Split(',', StringSplitOptions.TrimEntries);
        if (items.Length == 0 || items.Any(string.IsNullOrEmpty))
        {
            error = "The query parameter '$orderby' must list at least one property.";
            return false;
        }

        var parsed = new List<TableOrderBy>(items.Length);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            var parts = item.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length is < 1 or > 2 || !SqlIdentifierGuard.IsValidIdentifier(parts[0], maxLength: null))
            {
                error = $"The expression '{Truncate(item)}' in '$orderby' is not supported; use 'property [asc|desc]'.";
                return false;
            }

            bool descending = false;
            if (parts.Length == 2)
            {
                if (string.Equals(parts[1], "desc", StringComparison.OrdinalIgnoreCase))
                {
                    descending = true;
                }
                else if (!string.Equals(parts[1], "asc", StringComparison.OrdinalIgnoreCase))
                {
                    error = $"The direction '{Truncate(parts[1])}' in '$orderby' must be 'asc' or 'desc'.";
                    return false;
                }
            }

            if (!seen.Add(parts[0]))
            {
                error = $"The property '{parts[0]}' appears more than once in '$orderby'.";
                return false;
            }

            parsed.Add(new TableOrderBy(parts[0], descending));
        }

        columns = parsed;
        return true;
    }

    private static string Truncate(string value) => value.Length > 64 ? value[..64] : value;

    private static ODataQueryResult Error(int statusCode, string errorCode, string message, int? retryAfterSeconds = null) =>
        new(
            Success: false,
            StatusCode: statusCode,
            Payload: ODataResponseFormatter.FormatErrorResponse(errorCode, message),
            ErrorCode: errorCode,
            ErrorMessage: message,
            RetryAfterSeconds: retryAfterSeconds);
}
