namespace Autheris.Application.Mcp.Services;

using Autheris.Application.Governance.Ownership;
using Autheris.Application.Catalog;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Autheris.Domain.Options;
using static Autheris.Application.Mcp.Services.McpDatasetTools;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Discovery;

/// <summary>
/// MCP dataset tools (search_catalog listing, describe_dataset, sample_rows). Visibility follows the GraphQL catalog
/// (<see cref="McpCatalogVisibility"/>); rows are read only through <see cref="IGatewayExecutionService"/>, so consent,
/// Grants, row filters and masking apply exactly as for REST and GraphQL.
/// </summary>
public sealed partial class McpDatasetCatalog : IMcpDatasetCatalog
{
    public const int MaxListedDatasets = 200;
    public const int DefaultSampleRows = 5;
    public const int MaxSampleRows = 20;
    private const int ExampleColumns = 10;

    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IConsentRepository _consentRepository;
    private readonly IGatewayExecutionService _gatewayExecutionService;
    private readonly IGoldenQueryService? goldenQueryService;
    private readonly IOptions<GatewayOptions>? options;
    private readonly IGraphQlCatalogMap? graphQlMap;
    private readonly Autheris.Application.Governance.Interfaces.IEffectiveAccessExplanationService? explanationService;
    private readonly IContainerOwnership? dataOwnershipRepository;
    private readonly IConsentApprovalRepository? approvalRepository;
    private readonly IAuditLogRepository? auditLogRepository;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint? _decisionPoint;
    private readonly Autheris.Application.Governance.Interfaces.ISchemaSunsettingService? sunsettingService;
    private readonly Autheris.Domain.Interfaces.IConsentResolutionService consentResolution;
    private readonly ILogger<McpDatasetCatalog>? logger;
    private readonly ICatalogVisibilityService? visibility;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureCatalog? _procedureCatalog;
    private readonly Autheris.Application.Catalog.Localization.ILanguageNegotiator? _languageNegotiator;
    private readonly IOptions<CatalogLocalizationOptions>? _localizationOptions;
    private readonly Autheris.Application.DataSources.IDataSourceTransportGate _transportGate;
    private readonly McpAccessHints _hints;

    private McpAccessHints EffectiveHints =>
        McpEffectiveSwitchScope.Current is { } eff
            ? new McpAccessHints(eff, options?.Value.Mcp.Enabled ?? (eff is McpEffectiveToolSet))
            : _hints;
    private readonly Autheris.Application.Catalog.Discovery.IDiscoveryService? _discoveryService;
    private readonly Autheris.Application.Policy.Classification.ClassificationAccessResolver? _classificationResolver;
    private Autheris.Application.Policy.Classification.ClassificationAccessResolver? _fallbackResolver;

    [Microsoft.Extensions.DependencyInjection.ActivatorUtilitiesConstructor]
    public McpDatasetCatalog(
        ITableMetadataRepository metadataRepository,
        IConsentRepository consentRepository,
        IGatewayExecutionService gatewayExecutionService,
        IAuditLogRepository auditLogRepository,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint decisionPoint,
        IGoldenQueryService? goldenQueryService = null,
        IOptions<GatewayOptions>? options = null,
        IGraphQlCatalogMap? graphQlMap = null,
        Autheris.Application.Governance.Interfaces.IEffectiveAccessExplanationService? explanationService = null,
        IContainerOwnership? dataOwnershipRepository = null,
        IConsentApprovalRepository? approvalRepository = null,
        Autheris.Application.Governance.Interfaces.ISchemaSunsettingService? sunsettingService = null,
        Autheris.Domain.Interfaces.IConsentResolutionService? consentResolution = null,
        ILogger<McpDatasetCatalog>? logger = null,
        ICatalogVisibilityService? visibilityService = null,
        Autheris.Application.Procedures.Interfaces.IProcedureCatalog? procedureCatalog = null,
        Autheris.Application.Catalog.Localization.ILanguageNegotiator? languageNegotiator = null,
        IOptions<CatalogLocalizationOptions>? localizationOptions = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        IReadPathSwitches? switches = null,
        Autheris.Application.Catalog.Discovery.IDiscoveryService? discoveryService = null,
        Autheris.Application.Policy.Classification.ClassificationAccessResolver? classificationResolver = null)
    {
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _consentRepository = consentRepository ?? throw new ArgumentNullException(nameof(consentRepository));
        _gatewayExecutionService = gatewayExecutionService ?? throw new ArgumentNullException(nameof(gatewayExecutionService));
        this.auditLogRepository = auditLogRepository ?? throw new ArgumentNullException(nameof(auditLogRepository));
        _decisionPoint = decisionPoint ?? throw new ArgumentNullException(nameof(decisionPoint));
        this.goldenQueryService = goldenQueryService;
        this.options = options;
        this.graphQlMap = graphQlMap;
        this.explanationService = explanationService;
        this.dataOwnershipRepository = dataOwnershipRepository;
        this.approvalRepository = approvalRepository;
        this.sunsettingService = sunsettingService;
        // The default is the production resolver (stateless), never a weaker one (issue #127).
        this.consentResolution = consentResolution ?? new ConsentResolutionService();
        this.logger = logger;
        this.visibility = visibilityService;
        this._procedureCatalog = procedureCatalog;
        this._languageNegotiator = languageNegotiator;
        this._localizationOptions = localizationOptions;
        this._transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _hints = new McpAccessHints(switches, options?.Value.Mcp.Enabled ?? false);
        _discoveryService = discoveryService;
        _classificationResolver = classificationResolver;
    }

    public McpDatasetCatalog(
        ITableMetadataRepository metadataRepository,
        IConsentRepository consentRepository,
        IGatewayExecutionService gatewayExecutionService,
        IGoldenQueryService? goldenQueryService = null,
        IOptions<GatewayOptions>? options = null,
        IGraphQlCatalogMap? graphQlMap = null,
        Autheris.Application.Governance.Interfaces.IEffectiveAccessExplanationService? explanationService = null,
        IContainerOwnership? dataOwnershipRepository = null,
        IConsentApprovalRepository? approvalRepository = null,
        Autheris.Application.Governance.Interfaces.ISchemaSunsettingService? sunsettingService = null,
        Autheris.Domain.Interfaces.IConsentResolutionService? consentResolution = null,
        ILogger<McpDatasetCatalog>? logger = null,
        ICatalogVisibilityService? visibilityService = null,
        Autheris.Application.Procedures.Interfaces.IProcedureCatalog? procedureCatalog = null,
        Autheris.Application.Catalog.Localization.ILanguageNegotiator? languageNegotiator = null,
        IOptions<CatalogLocalizationOptions>? localizationOptions = null,
        Autheris.Application.DataSources.IDataSourceTransportGate? transportGate = null,
        IReadPathSwitches? switches = null,
        Autheris.Application.Catalog.Discovery.IDiscoveryService? discoveryService = null)
    {
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _consentRepository = consentRepository ?? throw new ArgumentNullException(nameof(consentRepository));
        _gatewayExecutionService = gatewayExecutionService ?? throw new ArgumentNullException(nameof(gatewayExecutionService));
        this.goldenQueryService = goldenQueryService;
        this.options = options;
        this.graphQlMap = graphQlMap;
        this.explanationService = explanationService;
        this.dataOwnershipRepository = dataOwnershipRepository;
        this.approvalRepository = approvalRepository;
        this.sunsettingService = sunsettingService;
        // The default is the production resolver (stateless), never a weaker one (issue #127).
        this.consentResolution = consentResolution ?? new ConsentResolutionService();
        this.logger = logger;
        this.visibility = visibilityService;
        this._procedureCatalog = procedureCatalog;
        this._languageNegotiator = languageNegotiator;
        this._localizationOptions = localizationOptions;
        this._transportGate = transportGate ?? Autheris.Application.DataSources.TransportGateFallback.Current;
        _hints = new McpAccessHints(switches, options?.Value.Mcp.Enabled ?? false);
        _discoveryService = discoveryService;
    }

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        CancellationToken ct) =>
        ListDatasetsAsync(principal, search, domain, offset: null, limit: null, tag: null, ct);

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        int? offset,
        int? limit,
        CancellationToken ct) =>
        ListDatasetsAsync(principal, search, domain, offset, limit, tag: null, language: null, ct);

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        int? offset,
        int? limit,
        string? tag,
        CancellationToken ct) =>
        ListDatasetsAsync(principal, search, domain, offset, limit, tag, language: null, ct);

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search = null,
        string? domain = null,
        int? offset = null,
        int? limit = null,
        string? tag = null,
        string? language = null,
        CancellationToken ct = default) =>
        ListDatasetsAsync(principal, search, domain, offset, limit, tag, language, overview: null, format: null, ct);

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        int? offset,
        int? limit,
        string? tag,
        string? language,
        bool? overview,
        string? format,
        CancellationToken ct = default) =>
        ListDatasetsAsync(principal, search, domain, offset, limit, tag, language, overview, format, accessStatus: null, ct);

    public Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        int? offset,
        int? limit,
        string? tag,
        string? language,
        bool? overview,
        string? format,
        string? accessStatus,
        CancellationToken ct = default) =>
        ListDatasetsAsync(principal, search, domain, offset, limit, tag, language, overview, format, accessStatus, graphQlField: null, ct);

    /// <summary>
    /// Issue #798 / #682: <paramref name="accessStatus"/> filters by caller access state; <paramref name="graphQlField"/>
    /// filters by exact case-sensitive GraphQL root field (zero or one dataset).
    /// </summary>
    public async Task<McpDatasetList> ListDatasetsAsync(
        ClaimsPrincipal principal,
        string? search,
        string? domain,
        int? offset,
        int? limit,
        string? tag,
        string? language,
        bool? overview,
        string? format,
        string? accessStatus,
        string? graphQlField,
        CancellationToken ct = default)
    {
        var accessFilter = CatalogAccessStatus.ParseFilter(accessStatus);
        TableIdentifier? graphQlTarget = null;
        if (graphQlField is not null)
        {
            graphQlTarget = graphQlMap == null || string.IsNullOrWhiteSpace(graphQlField)
                ? null
                : await graphQlMap.ResolveRootFieldAsync(graphQlField, ct).ConfigureAwait(false);
            if (graphQlTarget is null)
            {
                return EmptyDatasetList(offset, limit, language, overview);
            }
        }

        if (_discoveryService != null && !IsBypassed)
        {
            return await ListDatasetsWithDiscoveryAsync(principal, search, domain, offset, limit, tag, language, overview, format, accessFilter, graphQlTarget, ct).ConfigureAwait(false);
        }

        // F-C11: the service has already dropped every row the shaping rule maps to NotFound; the check below is the second line of
        // defence so such a row never reaches the filters, the total or the paging.
        var (allVisible, isAdminView) = await VisibleSetAsync(principal, ct).ConfigureAwait(false);
        var visible = allVisible
            .Where(t => Shape(isAdminView, t) != CatalogOutputShape.NotFound)
            .Where(t => graphQlTarget is not { } target || SameTable(t.Identifier, target))
            .ToList();

        // Issue #798: the caller's consents are read once; the filter runs on the visible set, before every count and page.
        (IReadOnlyList<Consent> ActiveConsents, IReadOnlyList<ConsentRequest> PendingRequests, bool IsAdmin)? callerConsents = null;
        if (accessFilter is { } wantedAccess)
        {
            var (filterConsents, filterRequests, filterIsAdmin) = await GetCallerConsentsAndRequestsAsync(principal, ct).ConfigureAwait(false);
            callerConsents = (filterConsents, filterRequests, filterIsAdmin);
            visible.RemoveAll(t => !CatalogAccessStatus.Matches(AccessStatusOf(t.Identifier, filterConsents, filterRequests, filterIsAdmin, IsBypassed), wantedAccess));
        }

        var negotiatedLanguage = _languageNegotiator?.NegotiateLanguage(language, _localizationOptions?.Value.SupportedLanguages, _localizationOptions?.Value.DefaultLanguage);

        // Domain Overview mode (token-efficient hierarchical exploration across 10,000+ tables)
        if (overview == true)
        {
            var matching = visible.Where(t =>
            {
                if (!string.IsNullOrWhiteSpace(domain) && !string.Equals(t.Identifier.Domain, domain.Trim(), StringComparison.OrdinalIgnoreCase))
                    return false;
                if (!string.IsNullOrWhiteSpace(search) && !Matches(t, search.Trim()))
                    return false;
                if (!string.IsNullOrWhiteSpace(tag) && !t.CatalogTags.Any(tg => string.Equals(tg, tag.Trim(), StringComparison.OrdinalIgnoreCase)))
                    return false;
                return true;
            }).ToList();

            var domainCounts = matching
                .GroupBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .Select(g => new McpDomainCount(g.Key, g.Count()))
                .OrderByDescending(d => d.TableCount)
                .ToList();

            return new McpDatasetList(
                Datasets: [],
                Total: matching.Count,
                Truncated: false,
                Guidance: EffectiveHints.OverviewGuidance(matching.Count, domainCounts.Count),
                Endpoints: null,
                Offset: 0,
                Limit: 0,
                NextOffset: null,
                Language: negotiatedLanguage,
                RequestedLanguage: language,
                Domains: domainCounts);
        }

        // Step 1: Lightweight candidate collection without eager materialization (supports 10,000+ tables with sub-millisecond overhead)
        var candidateTables = new List<(string Id, TableMetadata Table)>();
        foreach (var t in visible)
        {
            if (!string.IsNullOrWhiteSpace(domain) && !string.Equals(t.Identifier.Domain, domain.Trim(), StringComparison.OrdinalIgnoreCase))
                continue;
            if (!string.IsNullOrWhiteSpace(search) && !Matches(t, search.Trim()))
                continue;
            if (!string.IsNullOrWhiteSpace(tag) && !t.CatalogTags.Any(tg => string.Equals(tg, tag.Trim(), StringComparison.OrdinalIgnoreCase)))
                continue;

            candidateTables.Add((DatasetId(t.Identifier), t));
        }

        var candidateProcedures = new List<(string Id, RegisteredProcedure Proc)>();
        // Procedures are listed as GRANTED; any other access filter (or a GraphQL root field filter) leaves them out.
        if (_procedureCatalog != null && graphQlField is null && accessFilter is null or DiscoveryAccessState.Granted && string.IsNullOrWhiteSpace(tag))
        {
            var procQuery = new Autheris.Application.Procedures.Interfaces.ProcedureVisibilityQuery(
                Domain: domain,
                Mode: ProcedureMode.Read);
            var visibleProcedures = await _procedureCatalog.ListVisibleAsync(principal, procQuery, ct).ConfigureAwait(false);
            foreach (var proc in visibleProcedures.Where(p => p.Definition.Mode == ProcedureMode.Read && !string.IsNullOrWhiteSpace(p.Definition.ResultTable)))
            {
                var def = proc.Definition;
                var procId = $"procedure:{def.Name}";

                if (!string.IsNullOrWhiteSpace(domain) && !string.Equals(def.CatalogDomain, domain.Trim(), StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!string.IsNullOrWhiteSpace(tag))
                    continue;
                if (!string.IsNullOrWhiteSpace(search))
                {
                    var s = search.Trim();
                    bool matches = procId.Contains(s, StringComparison.OrdinalIgnoreCase) ||
                                   def.Name.Contains(s, StringComparison.OrdinalIgnoreCase) ||
                                   def.Summary.Contains(s, StringComparison.OrdinalIgnoreCase) ||
                                   (def.Description?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
                                   def.Parameters.Any(p => p.Name.Contains(s, StringComparison.OrdinalIgnoreCase));
                    if (!matches)
                        continue;
                }

                candidateProcedures.Add((procId, proc));
            }
        }

        // Step 2: Total count and sorting by Id (preserving exact existing sort order)
        var allCandidates = candidateTables.Select(c => (c.Id, Table: (TableMetadata?)c.Table, Proc: (RegisteredProcedure?)null))
            .Concat(candidateProcedures.Select(c => (c.Id, Table: (TableMetadata?)null, Proc: (RegisteredProcedure?)c.Proc)))
            .OrderBy(c => c.Id, StringComparer.Ordinal)
            .ToList();

        var total = allCandidates.Count;
        var effectiveOffset = Math.Max(0, offset ?? 0);
        var effectiveLimit = Math.Clamp(limit ?? 50, 1, MaxListedDatasets);
        var pagedCandidates = allCandidates.Skip(effectiveOffset).Take(effectiveLimit).ToList();

        // Step 3: Deferred materialization ONLY for the paged slice (50 items max)
        var (activeConsents, pendingRequests, isAdmin) = callerConsents ?? await GetCallerConsentsAndRequestsAsync(principal, ct).ConfigureAwait(false);
        var pagedSummaries = new List<McpDatasetSummary>(pagedCandidates.Count);
        var resultTables = await LoadProcedureResultTablesAsync(principal, pagedCandidates.Select(static c => c.Proc?.Definition), ct).ConfigureAwait(false);

        foreach (var c in pagedCandidates)
        {
            if (c.Table is { } t)
            {
                var graphQl = graphQlMap == null ? null : await graphQlMap.GetTableAsync(t.Identifier, ct).ConfigureAwait(false);
                var status = AccessStatusOf(t.Identifier, activeConsents, pendingRequests, isAdmin, IsBypassed);

                var resolved = negotiatedLanguage != null ? t.Table.Texts.Resolve(negotiatedLanguage) : null;
                var displayName = McpCatalogText.DisplayName(resolved?.Title ?? t.Table.DisplayName, t.Identifier.TableName);
                var description = DiscoveryTextSanitizer.Summarize(resolved?.Description ?? t.Table.Description);

                pagedSummaries.Add(new McpDatasetSummary(
                    c.Id,
                    displayName,
                    description,
                    ClassificationMetadata.IsTableSensitive(t) ? "CONFIDENTIAL" : "INTERNAL",
                    VisibleColumnCount(principal, t, activeConsents, isAdmin, status),
                    graphQl?.QueryField,
                    Tags: t.CatalogTags,
                    AccessStatus: status,
                    Kind: t.Table.ObjectKind.ToWire(),
                    Size: DatasetSizeClassifier.Resolve(t),
                    SqlName: SqlNameOf(t.Identifier, options?.Value)));
            }
            else if (c.Proc is { } proc)
            {
                var def = proc.Definition;
                int columnCount = 0;
                string sensitivity = "CONFIDENTIAL";
                if (def.ResultTableIdentifier is { } resId && resultTables.TryGetValue(resId, out var result))
                {
                    sensitivity = ClassificationMetadata.IsTableSensitive(result.Table) ? "CONFIDENTIAL" : "INTERNAL";
                    columnCount = result.VisibleColumnCount;
                }

                pagedSummaries.Add(new McpDatasetSummary(
                    Id: c.Id,
                    DisplayName: McpCatalogText.DisplayName(def.Summary, def.Name),
                    Description: DiscoveryTextSanitizer.Summarize(def.Description ?? def.Summary),
                    Sensitivity: sensitivity,
                    ColumnCount: columnCount,
                    GraphQlField: null,
                    Tags: null,
                    AccessStatus: "GRANTED",
                    Kind: "procedure"));
            }
        }

        var hasMore = effectiveOffset + pagedSummaries.Count < total;
        int? nextOffset = hasMore ? effectiveOffset + pagedSummaries.Count : null;

        var isCompact = string.Equals(format, "compact", StringComparison.OrdinalIgnoreCase);
        var guidance = EffectiveHints.Guidance();
        if (total > 100)
        {
            var tip = EffectiveHints.Tip(total);
            guidance = guidance is null ? tip.TrimStart() is { Length: > 0 } t ? t : null : guidance + tip;
        }

        // Token efficiency: omit redundant access paths when compact is requested or when paginating past page 0
        var endpoints = isCompact || effectiveOffset > 0 ? null : Endpoints();

        return new McpDatasetList(
            pagedSummaries,
            total,
            hasMore,
            guidance,
            endpoints,
            effectiveOffset,
            effectiveLimit,
            nextOffset,
            Language: negotiatedLanguage,
            RequestedLanguage: language);
    }

    public Task<McpDatasetDescription> DescribeDatasetAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct = default) =>
        DescribeDatasetAsync(principal, dataset, language: null, brief: false, ct);

    public Task<McpDatasetDescription> DescribeDatasetAsync(ClaimsPrincipal principal, string dataset, string? language, CancellationToken ct = default) =>
        DescribeDatasetAsync(principal, dataset, language, brief: false, ct);

    public Task<McpDatasetDescription> DescribeDatasetAsync(ClaimsPrincipal principal, string dataset, string? language, bool brief, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(dataset);
        return DescribeDatasetAsync(principal, dataset, graphQlField: null, language, brief, ct);
    }

    public Task<McpDatasetDescription> DescribeDatasetAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        string? language,
        bool brief,
        CancellationToken ct = default) =>
        DescribeDatasetAsync(principal, dataset, graphQlField, sqlName: null, language, brief, ct);

    public Task<McpDatasetDescription> DescribeDatasetAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        string? sqlName,
        string? language,
        bool brief,
        CancellationToken ct = default) =>
        DescribeDatasetAsync(principal, dataset, graphQlField, sqlName, language, brief, narrowing: null, ct);

    public async Task<McpDatasetDescription> DescribeDatasetAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        string? sqlName,
        string? language,
        bool brief,
        McpDescribeNarrowing.Request? narrowing,
        CancellationToken ct = default)
    {
        var effectiveDataset = await ResolveDescribeTargetAsync(principal, dataset, graphQlField, sqlName, ct).ConfigureAwait(false);
        if (effectiveDataset.TrimStart().StartsWith("procedure:", StringComparison.OrdinalIgnoreCase))
        {
            var procDesc = await DescribeProcedureDatasetAsync(principal, effectiveDataset.Trim(), ct).ConfigureAwait(false);
            return narrowing is null ? procDesc : McpDescribeNarrowing.Apply(procDesc, narrowing);
        }

        if (_discoveryService != null && !IsBypassed)
        {
            return await DescribeDatasetWithDiscoveryAsync(principal, effectiveDataset, language, brief, narrowing, ct).ConfigureAwait(false);
        }

        var totalStart = Stopwatch.GetTimestamp();
        var (table, shape) = await FindVisibleAsync(principal, effectiveDataset, ct).ConfigureAwait(false);
        var id = table.Identifier;

        var (activeConsents, pendingRequests, isAdmin) = await GetCallerConsentsAndRequestsAsync(principal, ct).ConfigureAwait(false);
        var accessStatus = AccessStatusOf(id, activeConsents, pendingRequests, isAdmin, options?.Value.IsMcpAuthBypassed == true);

        var negotiatedLanguage = _languageNegotiator?.NegotiateLanguage(language, _localizationOptions?.Value.SupportedLanguages, _localizationOptions?.Value.DefaultLanguage);

        var columnAccessLevels = ResolveColumnLevels(principal, table, activeConsents, isAdmin, isGranted: options?.Value.IsMcpAuthBypassed != string.Equals(accessStatus, "GRANTED", StringComparison.OrdinalIgnoreCase),
            bypass: options?.Value.IsMcpAuthBypassed == true);
        var sunsetRules = await LoadSunsettingRulesAsync(ct).ConfigureAwait(false);

        var skipGraphQlMap = brief || (narrowing is not null && !narrowing.WantsColumns && !narrowing.WantsGraphQlBlock && !narrowing.WantsExamples);
        var graphQl = skipGraphQlMap || graphQlMap == null ? null : await graphQlMap.GetTableAsync(id, ct).ConfigureAwait(false);
        var graphQlColumns = (graphQl?.Columns ?? []).ToDictionary(c => c.ColumnName, StringComparer.OrdinalIgnoreCase);

        // The access label is the data-path level seen through the sensitivity rule: a column graded sensitive is never reported as clear
        // (an explicit Clear on it is shown as mask). The key and index projection uses the same labels.
        string? AccessLabel(TableColumn c) => columnAccessLevels.TryGetValue(c.ColumnName, out var lvl)
            ? lvl switch
            {
                Autheris.Domain.Interfaces.ColumnAccessLevel.Clear when !ClassificationMetadata.IsColumnSensitive(table, c) => "clear",
                Autheris.Domain.Interfaces.ColumnAccessLevel.Clear or Autheris.Domain.Interfaces.ColumnAccessLevel.Mask => "mask",
                _ => null
            }
            : null;

        // I404-SC-L1/L4, #1105: keys and indexes only when every column is clear or masked for this caller (the level lookup fails closed to
        // Deny); a denied or discovery-hidden column omits the key or index whole.
        var keyVisibleColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in table.Columns)
        {
            if (AccessLabel(column) is not null)
            {
                keyVisibleColumns.Add(column.ColumnName);
            }
        }

        var keyView = Autheris.Application.DataSources.Services.DatasetIndexProjection.Project(table, keyVisibleColumns);
        var primaryKeys = new HashSet<string>(keyView.PrimaryKeyColumns, StringComparer.OrdinalIgnoreCase);

        var hiddenCols = await ResolveFallbackHiddenColumnsAsync(table, columnAccessLevels, activeConsents, principal, ct).ConfigureAwait(false);

        // Issue #799: the brief view carries column signatures (name, type, key flag, access) and what a correct query needs (key order,
        // indexes, required filters); McpCatalogWire.Brief drops everything else on the wire.
        if (brief)
        {
            var briefColumns = table.Columns.Select(c => new McpDatasetColumn(
                c.ColumnName,
                c.DataType,
                Description: null,
                ClassificationMetadata.IsColumnSensitive(table, c),
                primaryKeys.Contains(c.ColumnName),
                Access: AccessLabel(c))).ToList();

            // Issue #807: required filters only over the columns this answer lists.
            var briefFilters = Autheris.Application.DataSources.Services.RequiredFilterColumnProjection.Project(
                table, briefColumns.Select(static c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));

            var tableResolvedBrief = negotiatedLanguage != null ? table.Table.Texts.Resolve(negotiatedLanguage) : null;
            var briefResult = new McpDatasetDescription(
                DatasetId(id),
                McpCatalogText.DisplayName(tableResolvedBrief?.Title ?? table.Table.DisplayName, id.TableName),
                id.Domain,
                id.Schema,
                id.TableName,
                tableResolvedBrief?.Description ?? table.Table.Description,
                LongDescription: null,
                ClassificationMetadata.IsTableSensitive(table) ? "CONFIDENTIAL" : "INTERNAL",
                RequiresApproval: false,
                briefColumns,
                Examples: [],
                GraphQl: null,
                OtherAccess: null,
                Tags: table.CatalogTags,
                DataOwner: null,
                DataOwnerDelegates: null,
                AccessStatus: accessStatus,
                Indexes: keyView.Indexes,
                View: BriefView,
                RequiredFilterColumns: briefFilters.Columns.Count > 0 ? briefFilters.Columns : null,
                RequiredFilterColumnGroups: briefFilters.Groups.Count > 0 ? briefFilters.Groups : null,
                Language: negotiatedLanguage,
                RequestedLanguage: language,
                PrimaryKeyOrder: keyView.PrimaryKeyOrder,
                Size: DatasetSizeClassifier.Resolve(table),
                SqlName: SqlNameOf(id, options?.Value))
            {
                SourceDescription = DiscoveryTextSanitizer.SanitizeSourceDescription(table.Table.SourceDescription),
                SourceDialect = SourceDialectOf(table),
                SourceVersion = SourceVersionOf(table, options?.Value),
                Warnings = shape == CatalogOutputShape.Full && Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper.IsUnpagedHttpTable(table)
                    ? [McpDatasetDescription.UnpagedHttpNotice]
                    : null,
                OperationArguments = shape == CatalogOutputShape.Full ? McpDescribedOperations.MapHttpOperationArguments(table) : null
            };
            LogDescribeTiming(brief: true, examplesMs: 0, graphQlMs: 0, totalStart, relationCount: 0, exampleCount: 0);
            return narrowing is null ? briefResult : McpDescribeNarrowing.Apply(briefResult, narrowing);
        }

        var includeLongDesc = narrowing is null || narrowing.WantsLongDescription;
        var columns = table.Columns
            .Select(c =>
            {
                bool hideText = hiddenCols.Contains(c.ColumnName);
                graphQlColumns.TryGetValue(c.ColumnName, out var field);
                var deprecation = ResolveFieldDeprecation(id, c, sunsetRules);

                var colResolved = !hideText && negotiatedLanguage != null ? c.Texts.Resolve(negotiatedLanguage) : null;
                var colDisplayName = hideText ? null : (colResolved?.Title ?? c.DisplayName);
                var colDescription = hideText ? null : (colResolved?.Description ?? c.Description);

                return new McpDatasetColumn(
                    c.ColumnName,
                    c.DataType,
                    colDescription,
                    ClassificationMetadata.IsColumnSensitive(table, c),
                    primaryKeys.Contains(c.ColumnName),
                    field?.Field,
                    field?.GraphQlType,
                    hideText ? null : RestrictSemantics(c),
                    Deprecation: deprecation,
                    ValueProfile: null,
                    Access: AccessLabel(c),
                    DisplayName: colDisplayName,
                    LongDescription: hideText || !includeLongDesc ? null : DiscoveryTextSanitizer.SanitizeText(colResolved?.LongDescription ?? c.LongDescription, DiscoveryTextSanitizer.MaxDescriptionRunes * 4, allowNewlinesAndTabs: true),
                    SqlName: c.ColumnName);
            })
            .ToList();

        long examplesMs = 0;
        IReadOnlyList<McpDatasetExample> examples = [];
        if (narrowing is null || narrowing.WantsExamples)
        {
            var examplesStart = Stopwatch.GetTimestamp();
            var exampleHidden = ExampleHiddenColumns.Of(table, hiddenCols);
            exampleHidden.UnionWith(columnAccessLevels.Where(kv => kv.Value == Autheris.Domain.Interfaces.ColumnAccessLevel.Deny).Select(kv => kv.Key));
            examples = await LoadExamplesAsync(principal, id, graphQl, graphQlColumns, exampleHidden, ct).ConfigureAwait(false);
            examplesMs = (long)Stopwatch.GetElapsedTime(examplesStart).TotalMilliseconds;
        }

        var (dataOwner, dataOwnerDelegates) = await LoadOwnersAsync(principal, id, displayNameOnly: false, ct).ConfigureAwait(false);

        long graphQlMs = 0;
        McpGraphQlAccess? graphQlAccess = null;
        if (graphQlMap is not null && (narrowing is null || narrowing.WantsGraphQlBlock))
        {
            var graphQlStart = Stopwatch.GetTimestamp();
            graphQlAccess = await GraphQlAccessAsync(principal, id, graphQl, columns, ct, hiddenCols, narrowing).ConfigureAwait(false);
            graphQlMs = (long)Stopwatch.GetElapsedTime(graphQlStart).TotalMilliseconds;
        }

        // Issue #807: required filters only over the columns this answer lists.
        var requiredFilters = Autheris.Application.DataSources.Services.RequiredFilterColumnProjection.Project(
            table, columns.Select(static c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));

        var tableResolved = negotiatedLanguage != null ? table.Table.Texts.Resolve(negotiatedLanguage) : null;
        var tableDisplayName = McpCatalogText.DisplayName(tableResolved?.Title ?? table.Table.DisplayName, id.TableName);
        var tableDescription = tableResolved?.Description ?? table.Table.Description;
        var tableLongDescription = tableResolved?.LongDescription ?? table.Table.LongDescription;

        var (shownDomain, shownSchema, shownTable) = ShownParts(id);
        var fullDescription = new McpDatasetDescription(
            DatasetId(id),
            tableDisplayName,
            shownDomain,
            shownSchema,
            shownTable,
            tableDescription,
            tableLongDescription,
            ClassificationMetadata.IsTableSensitive(table) ? "CONFIDENTIAL" : "INTERNAL",
            RequiresApproval: false,
            columns,
            examples,
            graphQlAccess,
            table.Table.ObjectKind == DiscoveryObjectKind.SemanticModel ? SemanticModelAccess(id.TableName, obj: null) : DatasetAccess(id),
            Tags: table.CatalogTags,
            DataOwner: dataOwner,
            DataOwnerDelegates: dataOwnerDelegates,
            AccessStatus: accessStatus,
            Indexes: keyView.Indexes,
            RequiredFilterColumns: requiredFilters.Columns.Count > 0 ? requiredFilters.Columns : null,
            RequiredFilterColumnGroups: requiredFilters.Groups.Count > 0 ? requiredFilters.Groups : null,
            Language: negotiatedLanguage,
            RequestedLanguage: language,
            PrimaryKeyOrder: keyView.PrimaryKeyOrder,
            Size: DatasetSizeClassifier.Resolve(table),
            SqlName: SqlNameOf(id, options?.Value))
        {
            SourceDescription = DiscoveryTextSanitizer.SanitizeSourceDescription(table.Table.SourceDescription),
            SourceMeta = DiscoveryTextSanitizer.SanitizeSourceMeta(table.Table.SourceMeta),
            SourceDialect = SourceDialectOf(table),
            SourceVersion = SourceVersionOf(table, options?.Value),
            Warnings = shape == CatalogOutputShape.Full && Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper.IsUnpagedHttpTable(table)
                ? [McpDatasetDescription.UnpagedHttpNotice]
                : null,
            OperationArguments = shape == CatalogOutputShape.Full ? McpDescribedOperations.MapHttpOperationArguments(table) : null
        };

        LogDescribeTiming(brief: false, examplesMs, graphQlMs, totalStart, graphQlAccess?.Relations.Count ?? 0, examples.Count);
        return narrowing is null ? fullDescription : McpDescribeNarrowing.Apply(fullDescription, narrowing);
    }

    /// <summary>
    /// Active owners of a dataset. <paramref name="displayNameOnly"/> (the <c>Summary</c> view, BC-14) reports display names only, never
    /// SIDs, e-mail addresses or accounts; an owner without a display name is omitted.
    /// </summary>
    private async Task<(string? DataOwner, IReadOnlyList<string>? Delegates)> LoadOwnersAsync(ClaimsPrincipal principal, TableIdentifier id, bool displayNameOnly, CancellationToken ct)
    {
        if (dataOwnershipRepository == null)
        {
            return (null, null);
        }

        try
        {
            var owners = await dataOwnershipRepository.GetDataOwnersForTableAsync(id, ct).ConfigureAwait(false);
            var activeOwners = owners.Where(o => o.IsActive).ToList();
            if (displayNameOnly)
            {
                var names = activeOwners
                    .Select(o => o.DisplayName)
                    .Where(n => !string.IsNullOrWhiteSpace(n))
                    .Select(n => n!)
                    .ToList();
                return (names.FirstOrDefault(), names.Count > 1 ? names.Skip(1).ToList() : null);
            }

            if (activeOwners.Count == 0)
            {
                return (null, null);
            }

            static string Label(Autheris.Domain.Model.ContainerOwnerEntry o) =>
                !string.IsNullOrWhiteSpace(o.DisplayName) && !string.IsNullOrWhiteSpace(o.Email)
                    ? $"{o.DisplayName} <{o.Email}>"
                    : (!string.IsNullOrWhiteSpace(o.DisplayName) ? o.DisplayName : (!string.IsNullOrWhiteSpace(o.Email) ? o.Email : o.AdSid.Value));

            return (Label(activeOwners[0]), activeOwners.Count > 1 ? activeOwners.Skip(1).Select(Label).ToList() : null);
        }
        catch
        {
            // Fail-safe
            return (null, null);
        }
    }

    private async Task<McpDatasetDescription> DescribeProcedureDatasetAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct)
    {
        var procName = dataset["procedure:".Length..].Trim();
        if (string.IsNullOrWhiteSpace(procName) || _procedureCatalog == null)
        {
            throw new TableNotFoundException(new TableIdentifier("procedure", "dbo", procName ?? string.Empty));
        }

        // Fail-closed checks (OQ-35 / Decision D-153-1): unknown, inactive, invisible, non-read and result-less look alike.
        var registered = await _procedureCatalog.FindVisibleAsync(procName, principal, ct).ConfigureAwait(false);
        if (registered == null ||
            registered.Definition.Mode != ProcedureMode.Read ||
            string.IsNullOrWhiteSpace(registered.Definition.ResultTable))
        {
            throw new TableNotFoundException(new TableIdentifier("procedure", "dbo", procName));
        }

        var def = registered.Definition;
        var resId = def.ResultTableIdentifier;
        if (resId == null)
        {
            throw new TableNotFoundException(new TableIdentifier("procedure", "dbo", procName));
        }

        var resMeta = await _metadataRepository.GetTableMetadataAsync(resId.Value, ct).ConfigureAwait(false);
        if (resMeta == null)
        {
            throw new TableNotFoundException(new TableIdentifier("procedure", "dbo", procName));
        }

        // describing a procedure is gated like calling it (definition source plus the result table's source).
        await _transportGate.EnsureCatalogSourcesAsync(
            [
                string.IsNullOrWhiteSpace(def.DataSource) ? options?.Value.SqlEndpoints.Procedures.ConnectionName : def.DataSource,
                string.IsNullOrWhiteSpace(resMeta.Table.SourceName) ? resId.Value.Domain : resMeta.Table.SourceName
            ], ct).ConfigureAwait(false);

        var (activeConsents, pendingRequests, isAdmin) = await GetCallerConsentsAndRequestsAsync(principal, ct).ConfigureAwait(false);
        var accessStatus = options?.Value.IsMcpAuthBypassed == true
            ? "GRANTED"
            : CatalogVisibility.ComputeAccessStatus(resId.Value, activeConsents, pendingRequests, isAdmin);

        var result = (await DecideProcedureResultTablesAsync(principal, [resMeta], ct).ConfigureAwait(false))[resMeta.Identifier];
        var hiddenText = await ResolveFallbackHiddenColumnsAsync(resMeta, result.Levels, activeConsents, principal, ct).ConfigureAwait(false);

        // Project columns: Denied columns completely omitted; Masked -> "mask"; Clear -> "clear"
        var projectedColumns = new List<McpDatasetColumn>();
        foreach (var col in resMeta.Columns)
        {
            var level = result.LevelFor(def, col.ColumnName);
            if (level == ColumnAccessLevel.Deny)
            {
                continue; // completely omitted!
            }

            var access = level is ColumnAccessLevel.Mask or ColumnAccessLevel.RowDependent ? "mask" : "clear";
            projectedColumns.Add(new McpDatasetColumn(
                Name: col.ColumnName,
                Type: col.DataType,
                Description: hiddenText.Contains(col.ColumnName) ? null : DiscoveryTextSanitizer.SanitizeText(col.Description, DiscoveryTextSanitizer.MaxDescriptionRunes),
                Sensitive: ClassificationMetadata.IsColumnSensitive(resMeta, col),
                PrimaryKey: false,
                Access: access));
        }

        // Project parameters
        var parameters = def.Parameters
            .Select(p => new McpProcedureParameterInfo(
                Name: p.Name,
                SqlType: p.SqlType,
                ClrType: p.ClrType.Name,
                IsRequired: p.IsRequired,
                Description: p.Description))
            .ToList();

        return new McpDatasetDescription(
            Id: $"procedure:{def.Name}",
            DisplayName: McpCatalogText.DisplayName(def.Summary, def.Name),
            Domain: def.CatalogDomain,
            Schema: "procedure",
            Table: def.Name,
            Description: def.Summary,
            LongDescription: def.Description,
            Sensitivity: ClassificationMetadata.IsTableSensitive(resMeta) ? "CONFIDENTIAL" : "INTERNAL",
            RequiresApproval: false,
            Columns: projectedColumns,
            Examples: [],
            GraphQl: null,
            OtherAccess: null,
            Tags: null,
            DataOwner: null,
            DataOwnerDelegates: null,
            AccessStatus: accessStatus,
            Indexes: null,
            View: null,
            Kind: "procedure",
            Parameters: parameters);
    }

    /// <summary>The SQL dialect the gateway compiles for on the table's source (lower-case wire name), or null for a table that is not executable SQL.</summary>
    internal static string? SourceDialectOf(TableMetadata? table) =>
        table is { Table.DataSourceType: DataSourceType.Sql } &&
        DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect) &&
        Autheris.Application.Sql.SqlDialectMapper.IsExecutable(dialect) &&
        Autheris.Application.Sql.SqlDialectMapper.TryToTargetDialect(dialect, out var target)
            ? target.ToString().ToLowerInvariant()
            : null;

    /// <summary>The configured SQL Server version of the table's source connection, or null (other dialects, nothing configured).</summary>
    internal static string? SourceVersionOf(TableMetadata? table, GatewayOptions? gatewayOptions) =>
        gatewayOptions is not null && SourceDialectOf(table) == "sqlserver" &&
        Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(
            gatewayOptions, Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(table!))?.SqlServerVersion is { Length: > 0 } version
            ? version
            : null;

    /// <summary>Value of <see cref="McpDatasetDescription.View"/> for the allow-listed summary.</summary>
    public const string SummaryView = "summary";

    /// <summary>Issue #799: value of <see cref="McpDatasetDescription.View"/> for <c>describe_dataset(brief: true)</c>.</summary>
    public const string BriefView = "Brief";

    internal static CatalogOutputShape Shape(bool isAdminView, TableMetadata table) =>
        CatalogViewShaping.Resolve(isAdminView, table.CatalogView);

    private async Task<IReadOnlyList<FieldSunsettingRule>> LoadSunsettingRulesAsync(CancellationToken ct)
    {
        var list = new List<FieldSunsettingRule>();
        if (options?.Value.FieldSunsetting?.Rules is { Count: > 0 } configured)
        {
            list.AddRange(configured);
        }

        if (sunsettingService != null)
        {
            try
            {
                var serviceRules = await sunsettingService.GetRulesAsync(ct).ConfigureAwait(false);
                if (serviceRules is { Count: > 0 })
                {
                    list.AddRange(serviceRules);
                }
            }
            catch
            {
                // Fail-safe
            }
        }

        return list;
    }

    internal static FieldDeprecationInfo? ResolveFieldDeprecation(
        TableIdentifier tableId,
        TableColumn column,
        IReadOnlyList<FieldSunsettingRule>? rules)
    {
        if (rules is { Count: > 0 })
        {
            var fullId = $"{tableId.Domain}.{tableId.Schema}.{tableId.TableName}";
            var schemaTable = $"{tableId.Schema}.{tableId.TableName}";
            var match = rules.FirstOrDefault(r =>
                r.IsActive &&
                string.Equals(r.FieldName, column.ColumnName, StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(r.TargetTable, fullId, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(r.TargetTable, schemaTable, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(r.TargetTable, tableId.TableName, StringComparison.OrdinalIgnoreCase)));

            if (match != null)
            {
                return new FieldDeprecationInfo(
                    match.DeprecatedAt,
                    match.SunsetAt,
                    match.ReplacementField,
                    match.DeprecationReason);
            }
        }

        if (column.Meta is { Count: > 0 } meta)
        {
            meta.TryGetValue("deprecated_since", out var depStr);
            if (string.IsNullOrWhiteSpace(depStr))
            {
                meta.TryGetValue("deprecated_at", out depStr);
            }

            meta.TryGetValue("sunset_date", out var sunStr);
            if (string.IsNullOrWhiteSpace(sunStr))
            {
                meta.TryGetValue("sunset_at", out sunStr);
            }

            bool hasDep = !string.IsNullOrWhiteSpace(depStr) &&
                          DateTimeOffset.TryParse(depStr, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out _);
            bool hasSun = !string.IsNullOrWhiteSpace(sunStr) &&
                          DateTimeOffset.TryParse(sunStr, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out _);

            if (hasDep || hasSun)
            {
                var parsedDep = hasDep
                    ? DateTimeOffset.Parse(depStr!, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal)
                    : DateTimeOffset.Parse(sunStr!, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal).AddDays(-30);

                var parsedSun = hasSun
                    ? DateTimeOffset.Parse(sunStr!, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal)
                    : parsedDep.AddDays(90);

                meta.TryGetValue("replacement_field", out var replacement);
                if (!meta.TryGetValue("deprecation_reason", out var reason))
                {
                    meta.TryGetValue("reason", out reason);
                }

                return new FieldDeprecationInfo(
                    parsedDep,
                    parsedSun,
                    string.IsNullOrWhiteSpace(replacement) ? null : replacement.Trim(),
                    string.IsNullOrWhiteSpace(reason) ? null : reason.Trim());
            }
        }

        return null;
    }

    /// <summary>Raw column meta keys that are purely descriptive; every other key may carry data values (accepted values, ranges, examples, defaults).</summary>
    internal static readonly HashSet<string> DescriptiveMetaKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "role", "unit", "business_name", "dbt_model", "openmetadata_urn", "long_description", "specification",
        "deprecated_since", "sunset_date", "replacement_field", "deprecation_reason", "reason",
        "pii", "is_pii", "sensitivity", "foreign_key_table", "foreign_key_column"
    };

    /// <summary>
    /// Strips value-bearing column meta keys so only <see cref="DescriptiveMetaKeys"/> remain (fail closed).
    /// </summary>
    private static ColumnSemantics RestrictSemantics(TableColumn column)
    {
        var semantics = column.Semantics;
        if (column.Meta == null || column.Meta.Count == 0)
        {
            return semantics;
        }

        var descriptive = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in column.Meta)
        {
            if (DescriptiveMetaKeys.Contains(key))
            {
                descriptive[key] = value;
            }
        }

        return semantics with { RawMeta = descriptive };
    }

    /// <summary>Columns the caller may see for the table: a column whose level is Deny or not resolved is not counted.</summary>
    private int VisibleColumnCount(ClaimsPrincipal principal, TableMetadata table, IReadOnlyList<Consent> activeConsents, bool isAdmin, string accessStatus)
    {
        var levels = ResolveColumnLevels(principal, table, activeConsents, isAdmin,
            isGranted: options?.Value.IsMcpAuthBypassed != string.Equals(accessStatus, "GRANTED", StringComparison.OrdinalIgnoreCase),
            bypass: options?.Value.IsMcpAuthBypassed == true);
        return table.Columns.Count(c => levels.TryGetValue(c.ColumnName, out var level) && level != Autheris.Domain.Interfaces.ColumnAccessLevel.Deny);
    }

    /// <summary>
    /// Issue #127: the only producer of column levels for MCP dataset description. The level is the one the
    /// data path resolves for the same caller: token scopes from the claims overload (as <c>TableAccessPolicy</c>), consents
    /// of the caller, <see cref="Autheris.Domain.Interfaces.IConsentResolutionService"/> and
    /// <c>GetEffectiveColumnAccess</c>. A caller with an access status other than GRANTED (feature
    /// <c>ReleaseProfileToCatalogViewers</c>) gets the catalog baseline lowered by Deny-effect consents; a GRANTED caller whose
    /// decision is denied, and any resolution failure, yields Deny for every column. Nothing is cached across callers: a cache
    /// key here would have to include user SID and the hash of groups, roles and scopes.
    /// </summary>
    private IReadOnlyDictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel> ResolveColumnLevels(
        ClaimsPrincipal principal,
        TableMetadata table,
        IReadOnlyList<Consent> activeConsents,
        bool isAdmin,
        bool isGranted,
        bool bypass)
    {
        return CatalogCallerColumnLevels.Resolve(consentResolution, principal, table, activeConsents, isAdmin, isGranted, bypass, logger);
    }

    private async Task<IReadOnlyDictionary<TableIdentifier, McpProcedureResultTable>> LoadProcedureResultTablesAsync(ClaimsPrincipal principal, IEnumerable<ProcedureDefinition?> procedures, CancellationToken ct) =>
        await DecideProcedureResultTablesAsync(principal, await McpProcedureResultTable.TablesAsync(_metadataRepository, procedures, ct).ConfigureAwait(false), ct).ConfigureAwait(false);

    private Task<IReadOnlyDictionary<TableIdentifier, McpProcedureResultTable>> DecideProcedureResultTablesAsync(ClaimsPrincipal principal, IReadOnlyList<TableMetadata> tables, CancellationToken ct) =>
        McpProcedureResultTable.DecideAsync(tables, IsBypassed ? null : _decisionPoint, principal, async table =>
        {
            var (consents, requests, isAdmin) = await GetCallerConsentsAndRequestsAsync(principal, ct).ConfigureAwait(false);
            var isGranted = !IsBypassed && string.Equals(CatalogVisibility.ComputeAccessStatus(table.Identifier, consents, requests, isAdmin), "GRANTED", StringComparison.OrdinalIgnoreCase);
            return ResolveColumnLevels(principal, table, consents, isAdmin, isGranted, IsBypassed);
        }, logger, ct);

    private Task<(IReadOnlyList<Consent> ActiveConsents, IReadOnlyList<ConsentRequest> PendingRequests, bool IsAdmin)> GetCallerConsentsAndRequestsAsync(ClaimsPrincipal principal, CancellationToken ct) =>
        ResolveCallerConsentsAsync(principal, options?.Value, _consentRepository, approvalRepository, logger, ct);

    /// <summary>The caller's consents, pending requests and admin view; shared by the describe handler and the MCP guardrail.</summary>
    internal static async Task<(IReadOnlyList<Consent> ActiveConsents, IReadOnlyList<ConsentRequest> PendingRequests, bool IsAdmin)> ResolveCallerConsentsAsync(
        ClaimsPrincipal principal, GatewayOptions? gatewayOptions, IConsentRepository consentRepository, IConsentApprovalRepository? approvalRepository, ILogger? logger, CancellationToken ct)
    {
        var roles = principal.GetUserRoles();
        // The caller class comes from the canonical resolver.
        var scope = CallerScopeResolver.Resolve(principal);
        if (logger != null)
        {
            CallerScopeDiagnostics.ReportIfClaimlessAdmin(logger, principal, scope);
        }

        var isAdmin = CallerScopeResolver.IsAdminView(scope);
        if (isAdmin)
        {
            return (Array.Empty<Consent>(), Array.Empty<ConsentRequest>(), true);
        }

        var userSid = principal.GetUserSid();
        if (userSid == null || scope == CallerScope.None)
        {
            return (Array.Empty<Consent>(), Array.Empty<ConsentRequest>(), false);
        }
        var subjects = principal.GetGroupSids().Append(userSid.Value).ToList();
        var activeConsents = await consentRepository.GetAllActiveConsentsForSubjectsAsync(
            subjects, roles, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);

        IReadOnlyList<ConsentRequest> pendingRequests = Array.Empty<ConsentRequest>();
        if (approvalRepository != null)
        {
            try
            {
                pendingRequests = await approvalRepository.GetRequestsByRequesterSidAsync(userSid.Value, "PENDING", ct).ConfigureAwait(false);
            }
            catch
            {
                // Fail-safe
            }
        }

        return (activeConsents, pendingRequests, false);
    }

    /// <summary>The access status of a caller on a table, computed identically by the describe handler and the MCP guardrail.</summary>
    internal static string AccessStatusOf(
        TableIdentifier table, IReadOnlyList<Consent> activeConsents, IReadOnlyList<ConsentRequest> pendingRequests, bool isAdmin, bool authBypassed) =>
        authBypassed ? "GRANTED" : CatalogVisibility.ComputeAccessStatus(table, activeConsents, pendingRequests, isAdmin);

    public Task<EffectiveTableAccessDto> DescribeMyAccessAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct = default) =>
        DescribeMyAccessAsync(principal, dataset, graphQlField: null, ct);

    public Task<EffectiveTableAccessDto> DescribeMyAccessAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        CancellationToken ct = default) =>
        DescribeMyAccessAsync(principal, dataset, graphQlField, sqlName: null, ct);

    public async Task<EffectiveTableAccessDto> DescribeMyAccessAsync(
        ClaimsPrincipal principal,
        string? dataset,
        string? graphQlField,
        string? sqlName,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (explanationService == null)
        {
            throw new InvalidOperationException("EffectiveAccessExplanationService is not configured.");
        }

        return await DescribeMyAccessCoreAsync(principal, dataset, graphQlField, sqlName, ct).ConfigureAwait(false);
    }

    public async Task<McpDatasetSample> SampleRowsAsync(ClaimsPrincipal principal, string dataset, int? count, CancellationToken ct = default)
    {
        var (table, shape) = await FindVisibleAsync(principal, dataset, ct).ConfigureAwait(false);
        if (shape != CatalogOutputShape.Full)
        {
            throw new GatewayForbiddenException("Sample rows require full catalog access to the dataset.");
        }

        var rowCount = Math.Clamp(count ?? DefaultSampleRows, 1, MaxSampleRows);

        var (rows, decision) = await _gatewayExecutionService.ExecuteTableQueryAsync(
            principal,
            table.Identifier,
            first: rowCount,
            after: 0,
            queryArguments: null,
            requestedFields: null,
            requestHeaders: null,
            ct: ct).ConfigureAwait(false);

        if (!decision.IsAllowed)
        {
            throw new GatewayForbiddenException("Access denied by data governance policy.");
        }

        McpResultMasking.Report(McpResultMasking.HasMaskedValues(decision, table, rows));
        return new McpDatasetSample(DatasetId(table.Identifier), rows.Count, rows, IsSynthetic: false);
    }

    private string GraphQlEndpoint => options?.Value.GraphQL.EndpointPath is { Length: > 0 } path ? path : "/graphql";

    private async Task<IReadOnlySet<string>> ResolveFallbackHiddenColumnsAsync(
        TableMetadata table,
        IReadOnlyDictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel> columnAccessLevels,
        IReadOnlyList<Consent> activeConsents,
        ClaimsPrincipal principal,
        CancellationToken ct)
    {
        if (table.ColumnClassifications.Count == 0 && table.ColumnMaskOverrides.Count == 0 && _classificationResolver is null)
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
        // The host always injects the repository-backed resolver; the built-in-rules fallback is created once per catalog instance, not per call.
        var resolver = _classificationResolver ?? (_fallbackResolver ??= new Autheris.Application.Policy.Classification.ClassificationAccessResolver(
            new Autheris.Application.Sql.Masking.SqlDataMaskingProvider(Options.Create(options?.Value ?? new GatewayOptions()))));
        var allowGrants = activeConsents.Where(c => c.Effect == ConsentEffect.Allow && c.TableIdentifier == table.Identifier).ToList();
        var scopes = Autheris.Domain.Security.TokenAccessScope.GetScopeSet(principal.Claims);
        var (perGrant, combinedWinners) = await resolver.ResolveForTableAsync(table, allowGrants, scopes, ct: ct).ConfigureAwait(false);
        var hidden = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in table.Columns)
        {
            if (columnAccessLevels.TryGetValue(col.ColumnName, out var lvl) && lvl == Autheris.Domain.Interfaces.ColumnAccessLevel.Clear)
            {
                continue;
            }

            if ((combinedWinners.TryGetValue(col.ColumnName, out var w) && w.CatalogText == CatalogTextVisibility.Hidden) ||
                perGrant.Values.Any(g => g.TryGetValue(col.ColumnName, out var o) && o.AccessLevel != Autheris.Domain.Interfaces.ColumnAccessLevel.Clear && o.CatalogText == CatalogTextVisibility.Hidden))
            {
                hidden.Add(col.ColumnName);
            }
        }
        return hidden;
    }

    /// <summary>Dataset ids use the same <c>domain.schema.table</c> form as catalog objects.</summary>
    /// <summary>Persisted catalog tags of an already catalog-visible table, bounded for response extensions (blank tags dropped).</summary>
    public static IReadOnlyList<string> BoundedTags(TableMetadata table, int maxCount, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(table);
        var tags = new List<string>(Math.Min(table.CatalogTags.Count, maxCount));
        foreach (var tag in table.CatalogTags)
        {
            if (tags.Count >= maxCount)
            {
                break;
            }

            if (!string.IsNullOrWhiteSpace(tag))
            {
                tags.Add(tag.Length > maxLength ? tag[..maxLength] : tag);
            }
        }

        return tags;
    }

    /// <summary>
    /// The domain, schema and table <c>describe_dataset</c> shows: the parts of the short name for a product (<c>products</c>, schema, name) and a
    /// semantic model (<c>semantic</c>, empty schema, model), otherwise the catalog identity. The domain schema is never shown (#1762).
    /// </summary>
    internal static (string Domain, string Schema, string Table) ShownParts(TableIdentifier id) =>
        Autheris.Application.Catalog.CatalogObjectNames.TryShortParts(id, out var schema, out var name)
            ? (id.Domain.ToLowerInvariant(), schema ?? string.Empty, name)
            : (id.Domain, id.Schema, id.TableName);

    public static string DatasetId(TableIdentifier id) => Autheris.Application.Catalog.CatalogObjectNames.ShortName(id).ToLowerInvariant();

    /// <summary>
    /// The <c>search_catalog</c> id of a search hit (#627): the procedure id for a procedure, otherwise the table's dataset id,
    /// so a hit can be passed to <c>describe_dataset</c> unchanged.
    /// </summary>
    public static string DatasetIdOf(CatalogSearchHit hit) =>
        string.Equals(hit.Kind, CatalogEntryKey.KindProcedure, StringComparison.Ordinal) && hit.DatasetId is { } procedureId
            ? procedureId
            : DatasetId(hit.TableIdentifier);

    /// <summary>Parses a <c>domain.schema.table</c> dataset id with <see cref="Autheris.Domain.Common.DatasetId.TryParse"/> (strict, same as REST).</summary>
    public static bool TryParseDatasetId(string? dataset, out TableIdentifier id)
    {
        // The one strict parser of every channel: no trimming, no slash form, no percent decoding.
        return Autheris.Domain.Common.DatasetId.TryParse(dataset, out id);
    }

    private bool IsBypassed => options?.Value.IsMcpAuthBypassed == true;

    private CatalogCaller CallerOf(ClaimsPrincipal principal) =>
        new(principal, CatalogChannel.Mcp);

    /// <summary>
    /// The discoverable tables and the admin view that shaped them. SEC H-02: only the explicit (production-blocked) MCP auth bypass
    /// opens the whole catalog; it keeps its own admin view and never widens the shaping of the service.
    /// </summary>
    private async Task<(IReadOnlyList<TableMetadata> Tables, bool IsAdminView)> VisibleSetAsync(ClaimsPrincipal principal, CancellationToken ct)
    {
        if (IsBypassed)
        {
            return (await CatalogTablePageReader.ReadAllAsync(
                _metadataRepository, new CatalogTableQuery(IncludeInactive: false), ct: ct).ConfigureAwait(false), true);
        }

        if (visibility == null)
        {
            return ([], false);
        }

        var set = await visibility.GetVisibleAsync(CallerOf(principal), contract: null, ct).ConfigureAwait(false);
        return (set.Tables, set.IsAdminView);
    }

    /// <summary>
    /// The dataset a tool argument names for the caller: a <c>domain.schema.table</c> id, or a short product or semantic-model name (also a bare
    /// model name) resolved in the domain schema (#1762).
    /// </summary>
    internal static bool TryParseDatasetFor(ClaimsPrincipal principal, string? dataset, out TableIdentifier id) =>
        Autheris.Application.Catalog.CatalogObjectNames.TryParseStrict(dataset, allowBareModelName: true, out id);

    private async Task<(TableMetadata Table, CatalogOutputShape Shape)> FindVisibleAsync(ClaimsPrincipal principal, string dataset, CancellationToken ct)
    {
        if (!TryParseDatasetFor(principal, dataset, out var requested))
        {
            throw new ArgumentException("The dataset id must have the form 'domain.schema.table'.", nameof(dataset));
        }

        // A table the caller may not see (consent, tier), an inactive and an unknown one are reported identically
        // (no enumeration oracle).
        if (IsBypassed)
        {
            var found = await _metadataRepository.GetTableMetadataAsync(requested, ct).ConfigureAwait(false);
            // MCP-17: the single-row read does not filter is_active; inactive/quarantined tables stay NotFound.
            return found is { Table.IsActive: true } && Shape(true, found) != CatalogOutputShape.NotFound
                ? (found, Shape(true, found))
                : throw new TableNotFoundException(requested);
        }

        var row = visibility == null ? null : await visibility.FindVisibleAsync(CallerOf(principal), requested, ct).ConfigureAwait(false);
        // Second line of defence: a NotFound shape is unrepresentable in CatalogVisibleRow, but is never served.
        return row is { Shape: not CatalogOutputShape.NotFound } visible
            ? (visible.Table, visible.Shape)
            : throw new TableNotFoundException(requested);
    }
}
