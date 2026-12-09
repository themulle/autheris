namespace Autheris.Application.Mcp.Services;

using Autheris.Application.Tenancy;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Pipeline handler for executing MCP tools without bloating AiDataGuardrailService or GatewayMcpQueryExecutor.
/// </summary>
public sealed partial class McpToolExecutionHandler : IMcpToolExecutionHandler
{
    // Issue #702: no null members and no empty objects in tool results.
    private static readonly JsonSerializerOptions JsonOpts = McpResultJson.Options;

    // Structured tool errors (isError:true) use the stable codes of the MCP query executor; the messages are fixed texts.
    private const string InvalidParamsCode = "INVALID_PARAMS";
    private const string ForbiddenCode = "FORBIDDEN";
    private const string InvalidSearchQueryMessage = "The search query is invalid or too long.";

    /// <summary>Documented maximum and default of the candidate tables search_catalog / find_relevant_tables return.</summary>
    internal const int MaxCatalogSearchResults = 20;
    internal const int DefaultCatalogSearchResults = 5;

    private readonly IGovernedSqlExecutionService _sqlExecutionService;
    private readonly IGovernedDataQueryService _dataQueryService;
    private readonly ICatalogDiscoveryService _catalogDiscoveryService;
    private readonly IApiDispatcherService _apiDispatcherService;
    private readonly ILineageGraphStore _lineageGraphStore;
    private readonly ITableMetadataRepository _metadataRepo;
    private readonly ISemanticCatalogService? _semanticCatalog;
    private readonly Autheris.Application.Analytics.ISemanticMetricQueryService? _metricQueryService;
    private readonly TenantId? _catalogOwner;
    private readonly GatewayOptions? _gatewayOptions;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureCatalog? _procedureCatalog;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureExecutionService? _procedureExecutionService;
    private readonly IGraphQlCatalogMap? _graphQlMap;
    private readonly ICatalogSearchEngine? _searchEngine;
    private readonly Autheris.Application.Catalog.Visibility.IContainerCatalogService? _containerCatalog;
    private readonly ILogger<McpToolExecutionHandler> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly Autheris.Application.Common.Quota.IScopeQueryExecutionGuard _scopeGuard;
    private readonly Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? _catalogVisibility;
    private readonly IReadPathSwitches? _switches;
    private readonly Autheris.Application.Policy.Pdp.IAccessDecisionPoint? _accessDecisionPoint;
    private readonly Autheris.Application.Governance.Analysis.IQueryAnalysisService? _queryAnalysisService;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly Autheris.Application.Procedures.Interfaces.IProcedureRegistry? _procedureRegistry;
    private readonly Autheris.Application.Products.IDataProductRepository? _productRepository;
    private readonly Autheris.Application.Runtime.Jobs.Interfaces.IAsyncQueryJobManager? _jobManager;
    private readonly Autheris.Application.DataSources.Changes.IGovernedChangeDetectionService? _changeDetection;
    private readonly Autheris.Application.Security.IHitLStepUpTicketContext? _stepUpTicketContext;

    public McpToolExecutionHandler(
        IGovernedSqlExecutionService sqlExecutionService,
        IGovernedDataQueryService dataQueryService,
        ICatalogDiscoveryService catalogDiscoveryService,
        IApiDispatcherService apiDispatcherService,
        ILineageGraphStore lineageGraphStore,
        ITableMetadataRepository metadataRepo,
        ISemanticCatalogService? semanticCatalog = null,
        Autheris.Application.Analytics.ISemanticMetricQueryService? metricQueryService = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        Autheris.Application.Procedures.Interfaces.IProcedureCatalog? procedureCatalog = null,
        Autheris.Application.Procedures.Interfaces.IProcedureExecutionService? procedureExecutionService = null,
        IGraphQlCatalogMap? graphQlMap = null,
        ICatalogSearchEngine? searchEngine = null,
        ILogger<McpToolExecutionHandler>? logger = null,
        TimeProvider? timeProvider = null,
        Autheris.Application.Catalog.Visibility.IContainerCatalogService? containerCatalog = null,
        Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
        Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? catalogVisibility = null,
        IReadPathSwitches? switches = null,
        Autheris.Application.Policy.Pdp.IAccessDecisionPoint? accessDecisionPoint = null,
        Autheris.Application.Governance.Analysis.IQueryAnalysisService? queryAnalysisService = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        Autheris.Application.Procedures.Interfaces.IProcedureRegistry? procedureRegistry = null,
        Autheris.Application.Products.IDataProductRepository? productRepository = null,
        Autheris.Application.Runtime.Jobs.Interfaces.IAsyncQueryJobManager? jobManager = null,
        Autheris.Application.DataSources.Changes.IGovernedChangeDetectionService? changeDetection = null,
        Autheris.Application.Security.IHitLStepUpTicketContext? stepUpTicketContext = null)
    {
        _jobManager = jobManager;
        _stepUpTicketContext = stepUpTicketContext;
        _changeDetection = changeDetection;
        _catalogVisibility = catalogVisibility;
        _switches = switches;
        _accessDecisionPoint = accessDecisionPoint;
        _queryAnalysisService = queryAnalysisService;
        _protectionProvider = protectionProvider;
        _procedureRegistry = procedureRegistry;
        _productRepository = productRepository;
        _containerCatalog = containerCatalog;
        _scopeGuard = scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
        _catalogOwner = TenantResolver.EffectiveDefaultOf(gatewayOptions?.Value.Tenancy);
        _gatewayOptions = gatewayOptions?.Value;
        _sqlExecutionService = sqlExecutionService ?? throw new ArgumentNullException(nameof(sqlExecutionService));
        _dataQueryService = dataQueryService ?? throw new ArgumentNullException(nameof(dataQueryService));
        _catalogDiscoveryService = catalogDiscoveryService ?? throw new ArgumentNullException(nameof(catalogDiscoveryService));
        _apiDispatcherService = apiDispatcherService ?? throw new ArgumentNullException(nameof(apiDispatcherService));
        _lineageGraphStore = lineageGraphStore ?? throw new ArgumentNullException(nameof(lineageGraphStore));
        _metadataRepo = metadataRepo ?? throw new ArgumentNullException(nameof(metadataRepo));
        _semanticCatalog = semanticCatalog;
        _metricQueryService = metricQueryService;
        _procedureCatalog = procedureCatalog;
        _procedureExecutionService = procedureExecutionService;
        _graphQlMap = graphQlMap;
        _searchEngine = searchEngine;
        _logger = logger ?? NullLogger<McpToolExecutionHandler>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool CanHandle(string toolName) =>
        string.Equals(toolName, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.QueryDataset, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.SearchCatalog, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.FindRelevantTables, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.GetTableSchema, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.GetMyPermissions, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.ListDatasources, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.ListContainers, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.GetDataLineage, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.DescribeApi, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.InvokeApi, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.CallProcedure, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, McpDatasetTools.AnalyzeQuery, StringComparison.OrdinalIgnoreCase) ||
        McpDatasetTools.IsQueryJobTool(toolName) ||
        string.Equals(toolName, McpDatasetTools.GetChanges, StringComparison.OrdinalIgnoreCase) ||
        McpSemanticTools.IsSemanticTool(toolName);

    private const string QueryNextStep =
        "Call get_table_schema(datasets: [...]) to inspect required columns and join conditions, then generate query using query_sql or query_dataset.";

    /// <summary>
    /// Issue #804: the next step names the query tools only for candidates the caller can read; for the others it asks for an access
    /// request first. Built from the caller's own <c>accessStatus</c> values only; a candidate without a status keeps the query step.
    /// </summary>
    internal static string RecommendedNextStepFor(IReadOnlyList<McpUseCaseCandidate> candidates, IReadPathSwitches? switches = null)
    {
        var notReadable = candidates.Count(static c =>
            c.AccessStatus is not null && !string.Equals(c.AccessStatus, CatalogAccessStatus.Granted, StringComparison.Ordinal));
        if (switches is null)
        {
            if (notReadable == 0)
            {
                return QueryNextStep;
            }

            return notReadable == candidates.Count
                ? "None of these tables is readable for you (accessStatus is not GRANTED): request access to the tables you need before querying them; describe_my_access explains your current access."
                : "Call get_table_schema(datasets: [...]) for the candidates with accessStatus GRANTED to inspect required columns and join conditions, then generate query using query_sql or query_dataset. Request access to the other candidates before querying them.";
        }

        string? schemaStep = switches.IsToolEnabled(McpDatasetTools.GetTableSchema)
            ? "get_table_schema(datasets: [...])"
            : switches.IsToolEnabled(McpDatasetTools.DescribeDataset)
                ? "describe_dataset(dataset: ...)"
                : null;

        var queryTools = new List<string>(3);
        if (switches.IsToolEnabled(McpDatasetTools.QueryGraphQl)) queryTools.Add(McpDatasetTools.QueryGraphQl);
        if (switches.IsToolEnabled(McpDatasetTools.QuerySql)) queryTools.Add(McpDatasetTools.QuerySql);
        if (switches.RestDataEndpointEnabled && switches.IsToolEnabled(McpDatasetTools.QueryDataset)) queryTools.Add(McpDatasetTools.QueryDataset);
        string? queryNames = queryTools.Count switch
        {
            0 => null,
            1 => queryTools[0],
            _ => string.Join(", ", queryTools.Take(queryTools.Count - 1)) + " or " + queryTools[^1]
        };

        if (notReadable == 0)
        {
            if (schemaStep is not null && queryNames is not null)
            {
                return $"Call {schemaStep} to inspect required columns and join conditions, then generate query using {queryNames}.";
            }

            if (schemaStep is not null)
            {
                return $"Call {schemaStep} to inspect required columns and join conditions.";
            }

            return queryNames is not null
                ? $"Generate query using {queryNames}."
                : "Review the returned candidate tables and metadata.";
        }

        var canRequestAccess = switches.IsToolEnabled(McpDatasetTools.RequestAccess);
        var canDescribeAccess = switches.IsToolEnabled(McpDatasetTools.DescribeMyAccess);
        if (notReadable == candidates.Count)
        {
            var msg = "None of these tables is readable for you (accessStatus is not GRANTED)";
            if (canRequestAccess)
            {
                msg += queryNames is not null
                    ? ": request access to the tables you need before querying them"
                    : ": request access to the tables you need";
            }

            msg += canDescribeAccess
                ? "; describe_my_access explains your current access."
                : ".";
            return msg;
        }

        var grantedPart = schemaStep is not null && queryNames is not null
            ? $"Call {schemaStep} for the candidates with accessStatus GRANTED to inspect required columns and join conditions, then generate query using {queryNames}."
            : schemaStep is not null
                ? $"Call {schemaStep} for the candidates with accessStatus GRANTED to inspect required columns and join conditions."
                : queryNames is not null
                    ? $"Generate query using {queryNames} for the candidates with accessStatus GRANTED."
                    : "Use only the candidates with accessStatus GRANTED.";

        if (!canRequestAccess)
        {
            return grantedPart;
        }

        return queryNames is not null
            ? grantedPart + " Request access to the other candidates before querying them."
            : grantedPart + " Request access to the other candidates first.";
    }

    /// <summary>Issue #804: the optional <c>accessStatus</c> argument; absent or null is no filter, any value that is not a known status is invalid.</summary>
    private static bool TryReadAccessFilter(JsonElement root, out DiscoveryAccessState? filter)
    {
        filter = null;
        if (!root.TryGetProperty("accessStatus", out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return true;
        }

        return prop.ValueKind == JsonValueKind.String && CatalogAccessStatus.TryParseFilter(prop.GetString(), out filter);
    }

    /// <summary>
    /// Issue #447: the central tool error mapping. A transport denial from any gate call below becomes a tool error
    /// (<c>isError</c>) with the code <c>TRANSPORT_NOT_ALLOWED</c> and fixed text: no source name, no sub-reason.
    /// </summary>
    public async Task<string> ExecuteToolAsync(
        McpToolDefinition tool,
        string argumentsJson,
        McpSessionContext sessionContext,
        CancellationToken ct = default)
    {
        try
        {
            var userPrincipal = BuildUserPrincipal(sessionContext);
            return await _scopeGuard.RunAsync(userPrincipal, apiKey: null, sessionContext.ClientIp, (_, scopedCt) =>
                ExecuteToolCoreAsync(tool, argumentsJson, sessionContext, scopedCt), ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.ScopeConcurrencyExceededException ex)
        {
            return McpToolError.Serialize(new McpToolErrorBody(McpErrorCodes.ScopeConcurrencyExceeded, string.Empty) { RetryAfterSeconds = ex.RetryAfterSeconds });
        }
        catch (TimeoutException)
        {
            return CreateMcpError(
                sessionContext.TenantId, tool.Name, "QUERY_TIMEOUT",
                "The query exceeded the maximum allowed execution duration.");
        }
        catch (TransportNotAllowedException)
        {
            return CreateMcpError(
                sessionContext.TenantId, tool.Name, TransportNotAllowedException.Code,
                "Access to the data source is not allowed over this transport.");
        }
    }

    private async Task<string> ExecuteToolCoreAsync(
        McpToolDefinition tool,
        string argumentsJson,
        McpSessionContext sessionContext,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tool);
        ArgumentNullException.ThrowIfNull(sessionContext);

        using var argsDoc = JsonDocument.Parse(string.IsNullOrWhiteSpace(argumentsJson) ? "{}" : argumentsJson);
        var root = argsDoc.RootElement;
        var userPrincipal = BuildUserPrincipal(sessionContext);
        var tenantId = new TenantId(sessionContext.TenantId);
        var roles = sessionContext.Roles ?? [];
        bool isGovAdmin = Autheris.Application.Security.GatewayRoleEvaluator.HasTenantBoundRole(
            McpProtocolHandler.BuildPrincipalFromSession(sessionContext, _timeProvider),
            nameof(GatewayRole.GovernanceAdmin),
            tenantId.Value);
        bool isClusterAdmin = roles.Any(Autheris.Domain.Security.ClusterAdminPolicy.IsClusterAdminRole);
        var groupsFresh = !string.IsNullOrWhiteSpace(sessionContext.UserSid)
            && !sessionContext.GroupsDegraded
            && (sessionContext.GroupsExpireAt is null || sessionContext.GroupsExpireAt > _timeProvider.GetUtcNow());
        var requestContext = RequestContext.FromCaller(
            new CallerSecurityContext(
                UserSid: new Sid(!string.IsNullOrWhiteSpace(sessionContext.UserSid) ? sessionContext.UserSid : sessionContext.ServicePrincipalId),
                // SR-M-08: an app-only session (no user SID) carries no group SIDs, and stale/degraded group snapshots carry none.
                GroupSids: groupsFresh ? (sessionContext.GroupSids ?? []).Select(g => new Sid(g)).ToArray() : [],
                Roles: roles,
                Tenant: tenantId,
                IsGovernanceAdmin: isGovAdmin,
                IsClusterAdmin: isClusterAdmin),
            sessionContext.SessionId);
        requestContext = requestContext with { User = userPrincipal };

        if (string.Equals(tool.Name, McpDatasetTools.QuerySql, StringComparison.OrdinalIgnoreCase))
        {
            return await ExecuteQuerySqlAsync(tool, root, sessionContext, userPrincipal, tenantId, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.QueryDataset, StringComparison.OrdinalIgnoreCase))
        {
            if (!TryReadQueryDatasetRequest(root, sessionContext.TenantId, tool.Name, out var datasetRequest, out var argErrorJson))
            {
                return argErrorJson!;
            }

            try
            {
                var result = await _dataQueryService.ExecuteQueryAsync(datasetRequest!, requestContext, ct).ConfigureAwait(false);
                McpResultMasking.Report(result.Data.Count > 0 && result.Columns.Any(c => c.Masked));
                return JsonSerializer.Serialize(result, JsonOpts);
            }
            catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested) && McpToolError.TryMapQueryDatasetFailure(ex, out var mappedError))
            {
                // Fixed codes and texts only: the exception message can carry policy details (denied reasons, hidden table or column names).
                return mappedError;
            }
        }

        if (string.Equals(tool.Name, McpDatasetTools.SearchCatalog, StringComparison.OrdinalIgnoreCase))
        {
            var query = root.TryGetProperty("query", out var qProp) ? qProp.GetString() ?? "" : "";
            var domain = root.TryGetProperty("domain", out var dProp) ? dProp.GetString() : null;
            // The limit is caller-controlled: clamped to the documented maximum (default 5, max 20), like find_relevant_tables.
            var limit = root.TryGetProperty("limit", out var lProp) && lProp.TryGetInt32(out var l) ? Math.Clamp(l, 1, MaxCatalogSearchResults) : DefaultCatalogSearchResults;
            var modeStr = root.TryGetProperty("mode", out var mProp) ? mProp.GetString() : "hybrid";
            var language = root.TryGetProperty("language", out var langProp) ? langProp.GetString() : null;

            var mode = modeStr?.ToLowerInvariant() switch
            {
                "semantic" => CatalogSearchMode.SemanticVector,
                "keyword" => CatalogSearchMode.KeywordBm25,
                _ => CatalogSearchMode.Hybrid
            };

            var tagFilter = root.TryGetProperty("tag", out var tagProp) && tagProp.ValueKind == JsonValueKind.String ? tagProp.GetString()?.Trim() : null;
            if (string.IsNullOrEmpty(tagFilter))
            {
                tagFilter = null;
            }

            if (!TryReadAccessFilter(root, out var accessFilter))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, CatalogAccessStatus.InvalidFilterMessage);
            }

            // A tag narrows the already authorized hits: the search is widened to the documented maximum, then cut back to the requested limit.
            // Issue #804: the access filter is applied by the search itself, before ranking and the limit.
            var searchQuery = new CatalogSearchQuery(query, domain, tagFilter is null ? limit : MaxCatalogSearchResults, mode, ExpandRelations: true, Language: language, AccessStatus: accessFilter);
            IReadOnlyList<CatalogSearchHit> results;
            try
            {
                results = await _catalogDiscoveryService.SearchCatalogDetailedAsync(searchQuery, requestContext, ct).ConfigureAwait(false);
                if (tagFilter is not null)
                {
                    results = await FilterHitsByTagAsync(results, tagFilter, limit, ct).ConfigureAwait(false);
                }
            }
            catch (GatewayInvalidQueryException)
            {
                // Fixed text (e.g. CATALOG_SEARCH_QUERY_TOO_LONG): the query is never echoed.
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, InvalidSearchQueryMessage);
            }

            var requestedMode = string.IsNullOrWhiteSpace(modeStr) ? "hybrid" : modeStr.Trim().ToLowerInvariant();
            var effectiveMode = results
                .Select(h => h.EffectiveMode)
                .FirstOrDefault(m => !string.IsNullOrWhiteSpace(m))
                ?? _searchEngine?.ResolveEffectiveMode(mode)
                ?? "keyword";
            _logger.LogDebug(
                "Catalog search executed: requestedMode={RequestedMode}, effectiveMode={EffectiveMode}, hitCount={HitCount}.",
                requestedMode,
                effectiveMode,
                results.Count);

            var payloadItems = results.Select(h => new
            {
                table = McpDatasetCatalog.DatasetIdOf(h),
                sqlName = string.Equals(h.Kind, CatalogEntryKey.KindProcedure, StringComparison.Ordinal)
                    ? null
                    : McpDatasetCatalog.SqlNameOf(h.TableIdentifier, _gatewayOptions),
                domain = h.Domain,
                display_name = DiscoveryTextSanitizer.SanitizeText(h.DisplayName, DiscoveryTextSanitizer.MaxDisplayNameRunes),
                description = DiscoveryTextSanitizer.Summarize(h.Description),
                language = h.Language,
                relevance_score = Math.Round(h.CombinedScore, 4),
                accessStatus = h.AccessStatus,
                matched_terms = h.MatchedTerms.Select(t => DiscoveryTextSanitizer.SanitizeRequiredText(t, string.Empty, DiscoveryTextSanitizer.MaxDisplayNameRunes)).ToList(),
                matched_columns = h.RelevantColumns,
                matched_metrics = h.MatchedMetrics,
                columns = h.RelevantColumns.Select(c => new { name = c, sqlName = c }).ToList(),
                join_relations = h.RelatedJoinPaths.Select(r => new
                {
                    target_table = McpDatasetCatalog.DatasetId(r.ToTable),
                    direction = r.Incoming ? "incoming" : "outgoing",
                    join_condition = $"{h.TableIdentifier.TableName}.{r.FromColumn} = {r.ToTable.TableName}.{r.ToColumn}"
                })
            }).ToList();

            return SerializeBoundedList(payloadItems, items => new
            {
                contentNotice = McpDocTools.UntrustedContentNotice,
                total_hits = results.Count,
                query,
                mode = effectiveMode,
                datasets = items
            });
        }

        if (string.Equals(tool.Name, McpDatasetTools.FindRelevantTables, StringComparison.OrdinalIgnoreCase))
        {
            var useCase = root.TryGetProperty("use_case", out var ucProp) ? ucProp.GetString() ?? "" :
                          (root.TryGetProperty("query", out var qProp) ? qProp.GetString() ?? "" : "");
            var domain = root.TryGetProperty("domain", out var dProp) ? dProp.GetString() : null;
            var limit = root.TryGetProperty("limit", out var lProp) && lProp.TryGetInt32(out var l) ? Math.Clamp(l, 1, MaxCatalogSearchResults) : DefaultCatalogSearchResults;
            var language = root.TryGetProperty("language", out var langProp) ? langProp.GetString() : null;
            if (!TryReadAccessFilter(root, out var accessFilter))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, CatalogAccessStatus.InvalidFilterMessage);
            }

            var searchQuery = new CatalogSearchQuery(useCase, domain, limit, CatalogSearchMode.Hybrid, ExpandRelations: true, Language: language, AccessStatus: accessFilter);
            IReadOnlyList<CatalogSearchHit> results;
            try
            {
                results = await _catalogDiscoveryService.SearchCatalogDetailedAsync(searchQuery, requestContext, ct).ConfigureAwait(false);
            }
            catch (GatewayInvalidQueryException)
            {
                // Fixed text (e.g. CATALOG_SEARCH_QUERY_TOO_LONG): the use case is never echoed.
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, InvalidSearchQueryMessage);
            }

            var candidates = results.Select(h => new McpUseCaseCandidate(
                Dataset: McpDatasetCatalog.DatasetIdOf(h),
                Domain: h.Domain ?? h.TableIdentifier.Domain ?? "",
                Description: DiscoveryTextSanitizer.SanitizeText(h.Description, DiscoveryTextSanitizer.MaxDescriptionRunes),
                RelevanceScore: Math.Round(h.CombinedScore, 4),
                MatchedColumns: h.RelevantColumns,
                Relations: h.RelatedJoinPaths.Select(r => new McpTableRelation(
                    TargetTable: McpDatasetCatalog.DatasetId(r.ToTable),
                    FromColumn: r.FromColumn,
                    ToColumn: r.ToColumn)).ToList(),
                AccessStatus: h.AccessStatus
            )).ToList();

            return SerializeBoundedList(candidates, items => new
            {
                contentNotice = McpDocTools.UntrustedContentNotice,
                UseCase = useCase,
                TotalCandidates = results.Count,
                Candidates = items,
                RecommendedNextStep = RecommendedNextStepFor(candidates, (sessionContext.EffectiveSwitches as IReadPathSwitches) ?? _switches)
            });
        }

        if (string.Equals(tool.Name, McpDatasetTools.GetTableSchema, StringComparison.OrdinalIgnoreCase))
        {
            // Same parser as the guardrail's ABAC targets (McpDatasetTools.TableSchemaTargets): only the tables that were checked are read.
            if (!McpDatasetTools.TryGetTableSchemaDatasets(argumentsJson, out var requestedTables))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Invalid argument 'dataset' or 'datasets'.");
            }

            if (requestedTables.Count == 0)
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing required argument 'dataset' or 'datasets'.");
            }

            // Default true, as the input schema documents; only a JSON false turns relations off.
            var includeRelations = !(root.TryGetProperty("include_relations", out var irProp) && irProp.ValueKind == JsonValueKind.False);
            var visibleDetails = new Dictionary<TableIdentifier, CatalogDatasetDetail?>();
            var briefSchemas = new List<McpTableBriefSchema>();
            foreach (var tableId in requestedTables)
            {
                if (!visibleDetails.TryGetValue(tableId, out var detail))
                {
                    detail = await _catalogDiscoveryService.GetDatasetDetailAsync(tableId, requestContext, ct).ConfigureAwait(false);
                    visibleDetails[tableId] = detail;
                }

                if (detail == null)
                {
                    continue;
                }

                // Root field of the table and field of each visible column in the catalog GraphQL schema; only columns of the caller's own view are emitted.
                var graphQlMapping = _graphQlMap is null ? null : await _graphQlMap.GetTableAsync(tableId, ct).ConfigureAwait(false);
                var graphQlFields = graphQlMapping?.Columns.ToDictionary(m => m.ColumnName, m => m.Field, StringComparer.OrdinalIgnoreCase);

                var columns = DiscoveryColumnVisibility.VisibleColumns(detail).Select(c => new McpTableBriefColumn(
                    Name: c.Name,
                    Type: c.Type,
                    Description: c.Description,
                    PrimaryKey: c.IsPrimaryKey,
                    IsSensitive: !string.IsNullOrEmpty(c.Sensitivity) && !string.Equals(c.Sensitivity, "Public", StringComparison.OrdinalIgnoreCase) && !string.Equals(c.Sensitivity, "NORMAL", StringComparison.OrdinalIgnoreCase),
                    GraphQlField: graphQlFields is not null && graphQlFields.TryGetValue(c.Name, out var columnField) ? columnField : null,
                    // The caller's own state, from the same filtered detail row as the column list: clear, or mask for any masking rule.
                    Access: c.MaskingState switch
                    {
                        null or "" => null,
                        var state when string.Equals(state, "Clear", StringComparison.OrdinalIgnoreCase) => "clear",
                        var state when string.Equals(state, "Deny", StringComparison.OrdinalIgnoreCase) => null,
                        _ => "mask"
                    }
                )).ToList();

                // MCP-05: only declared relations are emitted, never guessed from column names.
                var relations = includeRelations
                    ? await DeclaredRelationsAsync(tableId, detail, visibleDetails, requestContext, ct).ConfigureAwait(false)
                    : [];

                briefSchemas.Add(new McpTableBriefSchema(
                    Dataset: detail.DatasetId,
                    Domain: detail.Domain,
                    Description: detail.Description,
                    PrimaryKeys: detail.PrimaryKeys,
                    Columns: columns,
                    Relations: relations,
                    GraphQlField: graphQlMapping?.QueryField));
            }

            return JsonSerializer.Serialize(new McpTableSchemaResult(briefSchemas.Count, briefSchemas), JsonOpts);
        }

        if (string.Equals(tool.Name, McpDatasetTools.GetMyPermissions, StringComparison.OrdinalIgnoreCase))
        {
            var dataset = root.TryGetProperty("dataset", out var dsProp) ? dsProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(dataset) || !McpDatasetCatalog.TryParseDatasetId(dataset, out var tableId))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing or invalid required argument 'dataset'.");
            }

            var detail = await _catalogDiscoveryService.GetDatasetDetailAsync(tableId, requestContext, ct).ConfigureAwait(false);
            if (detail == null)
            {
                return JsonSerializer.Serialize(new { dataset, allowed = false, message = "Access denied or dataset not found." }, JsonOpts);
            }

            return JsonSerializer.Serialize(new
            {
                dataset = detail.DatasetId,
                allowed = true,
                isActive = detail.IsActive,
                sensitivity = detail.Sensitivity,
                columns = DiscoveryColumnVisibility.VisibleColumns(detail).Select(c => new
                {
                    name = c.Name,
                    type = c.Type,
                    masking = c.MaskingState,
                    isPrimaryKey = c.IsPrimaryKey,
                    isPii = c.IsPiiIndicator
                })
            }, JsonOpts);
        }

        if (string.Equals(tool.Name, McpDatasetTools.ListDatasources, StringComparison.OrdinalIgnoreCase))
        {
            // Data sources disclose endpoint URLs and authentication state: administrator view only (canonical caller class).
            var datasourceScope = CallerScopeResolver.Resolve(userPrincipal, _catalogOwner);
            if (!CallerScopeResolver.IsAdminView(datasourceScope))
            {
                return CreateMcpError(
                    sessionContext.TenantId,
                    tool.Name,
                    ForbiddenCode,
                    CallerScopeResolver.DatasourceListingDenial(userPrincipal, datasourceScope));
            }

            var status = root.TryGetProperty("status", out var sProp) ? sProp.GetString() : null;
            var datasources = await _catalogDiscoveryService.ListDatasourcesAsync(requestContext, ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(status))
            {
                datasources = datasources.Where(d => string.Equals(d.Status, status, StringComparison.OrdinalIgnoreCase)).ToList();
            }

            return JsonSerializer.Serialize(datasources, JsonOpts);
        }

        if (string.Equals(tool.Name, McpDatasetTools.ListContainers, StringComparison.OrdinalIgnoreCase))
        {
            return await McpContainerCatalog.ListAsync(_containerCatalog, tenantId, userPrincipal, root, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.GetDataLineage, StringComparison.OrdinalIgnoreCase))
        {
            var dataset = root.TryGetProperty("dataset", out var dsProp) ? dsProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(dataset))
            {
                return CreateMcpError(sessionContext.TenantId, tool.Name, InvalidParamsCode, "Missing required argument 'dataset'.");
            }

            // Shared with the REST dataset detail (include=lineage): unknown, foreign and hidden nodes get one indistinguishable answer, and downstream
            // consumers the caller cannot see are left out.
            var lineage = await DatasetLineageReader.ReadAsync(
                _lineageGraphStore,
                async (id, token) => await _catalogDiscoveryService.GetDatasetDetailAsync(id, requestContext, token).ConfigureAwait(false) != null,
                dataset,
                sessionContext.TenantId,
                isClusterAdmin,
                ct).ConfigureAwait(false);
            if (lineage == null)
            {
                return JsonSerializer.Serialize(new
                {
                    dataset,
                    hasLineage = false,
                    message = $"No lineage graph found for '{dataset}'."
                }, JsonOpts);
            }

            return JsonSerializer.Serialize(new
            {
                dataset = lineage.Dataset,
                name = lineage.Name,
                type = lineage.Type.ToString(),
                downstreamNodes = lineage.DownstreamNodes,
                ownerTeam = lineage.OwnerTeam,
                hasLineage = true
            }, JsonOpts);
        }

        if (string.Equals(tool.Name, McpDatasetTools.DescribeApi, StringComparison.OrdinalIgnoreCase))
        {
            var endpoint = root.TryGetProperty("endpoint", out var epProp) ? epProp.GetString() ?? "" : "";
            var method = root.TryGetProperty("method", out var mProp) ? mProp.GetString() : null;

            return await _apiDispatcherService.DescribeApiAsync(endpoint, method, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.InvokeApi, StringComparison.OrdinalIgnoreCase))
        {
            var endpoint = root.TryGetProperty("endpoint", out var epProp) ? epProp.GetString() ?? "" : "";
            var method = root.TryGetProperty("method", out var mProp) ? mProp.GetString() ?? "GET" : "GET";

            Dictionary<string, object?>? parameters = null;
            if (root.TryGetProperty("parameters", out var pProp) && pProp.ValueKind == JsonValueKind.Object)
            {
                parameters = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var prop in pProp.EnumerateObject())
                {
                    parameters[prop.Name] = prop.Value.ToString();
                }
            }

            object? body = root.TryGetProperty("body", out var bProp) ? bProp : null;
            return await _apiDispatcherService.InvokeApiAsync(endpoint, method, parameters, body, requestContext, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpSemanticTools.ListMetrics, StringComparison.OrdinalIgnoreCase))
        {
            return await McpSemanticTools.ExecuteListMetricsAsync(
                _semanticCatalog ?? new Autheris.Application.Catalog.Semantic.InMemorySemanticCatalog(),
                userPrincipal,
                new Autheris.Application.Catalog.Semantic.SemanticTenancy(_catalogOwner),
                argumentsJson,
                ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpSemanticTools.DescribeMetric, StringComparison.OrdinalIgnoreCase))
        {
            return await McpSemanticTools.ExecuteDescribeMetricAsync(
                _semanticCatalog ?? new Autheris.Application.Catalog.Semantic.InMemorySemanticCatalog(),
                userPrincipal,
                new Autheris.Application.Catalog.Semantic.SemanticTenancy(_catalogOwner),
                argumentsJson,
                ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpSemanticTools.QueryMetrics, StringComparison.OrdinalIgnoreCase))
        {
            if (_metricQueryService == null)
            {
                return McpToolError.Serialize("NOT_AVAILABLE", "Semantic metric query service is not configured.");
            }

            return await McpSemanticTools.ExecuteQueryMetricsAsync(
                _metricQueryService, userPrincipal, argumentsJson, McpRowCap.ResolveToolCap(_gatewayOptions?.Mcp), ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.CallProcedure, StringComparison.OrdinalIgnoreCase))
        {
            return await ExecuteCallProcedureAsync(root, userPrincipal, sessionContext, tenantId, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.AnalyzeQuery, StringComparison.OrdinalIgnoreCase))
        {
            return await ExecuteAnalyzeQueryAsync(tool, root, sessionContext, userPrincipal, ct).ConfigureAwait(false);
        }

        if (McpDatasetTools.IsQueryJobTool(tool.Name))
        {
            return await ExecuteQueryJobToolAsync(tool.Name, root, userPrincipal, tenantId, ct).ConfigureAwait(false);
        }

        if (string.Equals(tool.Name, McpDatasetTools.GetChanges, StringComparison.OrdinalIgnoreCase))
        {
            return await ExecuteGetChangesAsync(root, userPrincipal, tenantId, sessionContext.ClientIp, ct).ConfigureAwait(false);
        }

        throw new NotSupportedException($"Tool '{tool.Name}' is not supported by McpToolExecutionHandler.");
    }

    private async Task<string> ExecuteCallProcedureAsync(
        JsonElement root,
        ClaimsPrincipal userPrincipal,
        McpSessionContext sessionContext,
        TenantId tenantId,
        CancellationToken ct)
    {
        // without the procedure services (kill switch off) the tool is answered like an unknown one, before any
        // argument is looked at; never NOT_AVAILABLE, which would reveal the feature.
        if (_procedureCatalog == null || _procedureExecutionService == null)
        {
            return CreateMcpError(sessionContext.TenantId, McpDatasetTools.CallProcedure, McpErrorCodes.ToolNotAvailable,
                McpErrorCodes.FixedMessage(McpErrorCodes.ToolNotAvailable));
        }

        // Same parsing as the guardrail's ABAC and four-eyes targets, so the checked procedure is the one that runs.
        var procName = McpDatasetTools.ProcedureNameArgument(root.GetRawText());
        if (procName == null)
        {
            return CreateMcpError(sessionContext.TenantId, McpDatasetTools.CallProcedure, "INVALID_PARAMS", "Missing required argument 'procedure_name'.");
        }

        var rawInputs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("arguments", out var argsProp) && argsProp.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in argsProp.EnumerateObject())
            {
                rawInputs[prop.Name] = prop.Value.ValueKind switch
                {
                    JsonValueKind.String => prop.Value.GetString(),
                    JsonValueKind.Number => prop.Value.TryGetInt64(out var l) ? l : prop.Value.GetDouble(),
                    JsonValueKind.True => true,
                    JsonValueKind.False => false,
                    JsonValueKind.Null => null,
                    _ => prop.Value.ToString()
                };
            }
        }

        // the procedure reads no more rows than the MCP row cap allows; a client value only lowers it.
        int rowCap = McpRowCap.ResolveToolCap(_gatewayOptions?.Mcp);
        int maxRows = Math.Min(100, rowCap);
        if (root.TryGetProperty("max_rows", out var mrProp) && mrProp.TryGetInt32(out var mr))
        {
            maxRows = Math.Clamp(mr, 1, rowCap);
        }
        rawInputs["limit"] = maxRows;

        bool isReadOnlyCaller = userPrincipal.IsReadOnly() || sessionContext.IsReadOnly;
        // Unknown and invisible procedures both fall through to the executor, which answers and audits them alike.
        var reg = await _procedureCatalog.FindVisibleAsync(procName, userPrincipal, tenantId, ct).ConfigureAwait(false);
        if (reg != null && isReadOnlyCaller && reg.Definition.Mode != ProcedureMode.Read)
        {
            return CreateMcpError(sessionContext.TenantId, McpDatasetTools.CallProcedure, "FORBIDDEN", "This token only permits read access; write procedures are rejected.");
        }

        try
        {
            using var callScope = Autheris.Application.Procedures.Interfaces.ProcedureCallScope.Enter(Autheris.Application.Procedures.Interfaces.ProcedureCallTransport.Mcp);
            var result = await _procedureExecutionService.ExecuteAsync(procName, rawInputs, userPrincipal, tenantId, ct).ConfigureAwait(false);

            McpResultMasking.Report(result.HasMaskedValues && result.Rows.Count > 0);
            var rows = result.Rows;
            bool truncated = result.Truncated || rows.Count > maxRows;
            if (rows.Count > maxRows)
            {
                rows = rows.Take(maxRows).ToList();
            }

            return JsonSerializer.Serialize(new
            {
                columns = result.Columns,
                rows = rows,
                rowCount = rows.Count,
                truncated = truncated
            }, JsonOpts);
        }
        catch (KeyNotFoundException)
        {
            return McpToolError.Serialize(McpErrorCodes.ResourceNotFound, string.Empty);
        }
        catch (Autheris.Application.Procedures.Interfaces.ProcedureBusinessException)
        {
            // Never the mapped or database text: the fixed message of the code.
            return McpToolError.Serialize(McpErrorCodes.ProcedureRejected, string.Empty);
        }
        catch (Autheris.Application.Procedures.Interfaces.ProcedureUnavailableException)
        {
            return CreateMcpError(sessionContext.TenantId, McpDatasetTools.CallProcedure, "NOT_AVAILABLE", "Procedure endpoint is currently unavailable.");
        }
        catch (HitLStepUpRequiredException ex)
        {
            // A step-up challenge raised while the procedure ran: the caller gets the ticket to approve, not an execution failure.
            return McpToolError.FailStepUpRequired(ex.TicketId).ContentJson;
        }
        catch (GatewayForbiddenException)
        {
            return McpToolError.Serialize(McpErrorCodes.ResourceNotFound, string.Empty);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not TransportNotAllowedException and not TimeoutException)
        {
            return CreateMcpError(sessionContext.TenantId, McpDatasetTools.CallProcedure, "EXECUTION_FAILED", "Procedure execution failed.");
        }
    }

    /// <summary>
    /// Issue #711: the declared relations of a table (catalog GraphQL schema) as single column pairs. Like <c>describe_dataset</c>
    /// (issue #392) a relation is listed only towards a table the caller can see and only when its join columns are listed for the
    /// caller on both sides. A composite key is not listed: one entry carries one column pair.
    /// </summary>
    private async Task<IReadOnlyList<McpTableRelation>> DeclaredRelationsAsync(
        TableIdentifier table,
        CatalogDatasetDetail detail,
        Dictionary<TableIdentifier, CatalogDatasetDetail?> visibleDetails,
        RequestContext requestContext,
        CancellationToken ct)
    {
        if (_graphQlMap == null || DiscoveryColumnVisibility.VisibleColumns(detail).Count == 0)
        {
            return [];
        }

        var mapping = await _graphQlMap.GetTableAsync(table, ct).ConfigureAwait(false);
        if (mapping == null)
        {
            return [];
        }

        var relations = new List<McpTableRelation>();
        foreach (var relation in mapping.Relations)
        {
            if (relation.Columns is not [var fromColumn] || relation.TargetColumns is not [var toColumn] || !Lists(detail, fromColumn))
            {
                continue;
            }

            if (!visibleDetails.TryGetValue(relation.Target, out var target))
            {
                target = await _catalogDiscoveryService.GetDatasetDetailAsync(relation.Target, requestContext, ct).ConfigureAwait(false);
                visibleDetails[relation.Target] = target;
            }

            if (target != null && Lists(target, toColumn))
            {
                relations.Add(new McpTableRelation(McpDatasetCatalog.DatasetId(relation.Target), fromColumn, toColumn));
            }
        }

        return relations;

        static bool Lists(CatalogDatasetDetail dataset, string column) =>
            DiscoveryColumnVisibility.VisibleColumns(dataset).Any(c => string.Equals(c.Name, column, StringComparison.OrdinalIgnoreCase));
    }

    private async Task<IReadOnlyList<CatalogSearchHit>> FilterHitsByTagAsync(IReadOnlyList<CatalogSearchHit> hits, string tag, int limit, CancellationToken ct)
    {
        var kept = new List<CatalogSearchHit>(Math.Min(limit, hits.Count));
        foreach (var hit in hits)
        {
            if (kept.Count >= limit)
            {
                break;
            }

            if (!string.Equals(hit.Kind, "table", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var metadata = await _metadataRepo.GetTableMetadataAsync(hit.TableIdentifier, ct).ConfigureAwait(false);
            if (metadata is not null && metadata.CatalogTags.Any(t => string.Equals(t, tag, StringComparison.OrdinalIgnoreCase)))
            {
                kept.Add(hit);
            }
        }

        return kept;
    }

    private static string CreateMcpError(string tenantId, string tool, string code, string message) =>
        McpToolError.Serialize(code, message);

    private static string SerializeBoundedList<T>(IReadOnlyList<T> items, Func<IReadOnlyList<T>, object> envelope)
    {
        var slice = items;
        while (slice.Count > 0)
        {
            var json = JsonSerializer.Serialize(envelope(slice), JsonOpts);
            if (System.Text.Encoding.UTF8.GetByteCount(json) <= DiscoveryTextSanitizer.MaxMcpPayloadBytes)
            {
                return json;
            }

            var nextCount = slice.Count == 1 ? 0 : slice.Count / 2;
            slice = slice.Take(nextCount).ToList();
        }

        return JsonSerializer.Serialize(envelope([]), JsonOpts);
    }

    private ClaimsPrincipal BuildUserPrincipal(McpSessionContext session) => BuildUserPrincipal(session, _timeProvider);

    /// <summary>The principal a tool executes as; the guardrail decides with the same principal.</summary>
    internal static ClaimsPrincipal BuildUserPrincipal(McpSessionContext session, TimeProvider timeProvider)
    {
        // SR-M-08: same principal as the other MCP paths (user SID, groups, claims, read-only marker); app-only sessions stay marked as such.
        var principal = McpProtocolHandler.BuildPrincipalFromSession(session, timeProvider)!;
        if (!string.IsNullOrWhiteSpace(session.TenantId) && principal.Identity is ClaimsIdentity identity)
        {
            identity.AddClaim(new Claim("tid", session.TenantId));
        }

        return principal;
    }
}
