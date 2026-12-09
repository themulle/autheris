namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.DataSources;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Tree;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine.Governance;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// Executes governed dbt Semantic Layer metric queries (#38).
/// Enforces table or metric-scoped consent (<c>metric:&lt;name&gt;</c>), caller RLS row filters on the underlying semantic model relation,
/// masked column rejection (<c>AGGREGATION_ON_MASKED_COLUMN</c>), k-anonymity minimum group size thresholds, and audit logging.
/// </summary>
public sealed partial class SemanticMetricQueryService : ISemanticMetricQueryService
{
    private readonly IIndividualGrantLimits _grantLimits;
    /// <summary>Fixed caller-facing message for a denied or missing backing table; carries no table, metric or reason text.</summary>
    internal const string DeniedMessage = "Access denied.";

    private readonly ISemanticCatalogService _catalogService;
    private readonly IGovernedAggregationService _aggregationService;
    private readonly ITableMetadataRepository _metadataRepository;
    private readonly IConsentRepository? _consentRepository;
    private readonly IAccessDecisionPoint _pdp;
    private readonly ILogger<SemanticMetricQueryService>? _logger;
    private readonly IAuditWriter? _auditWriter;
    private readonly SemanticTenancy _tenancy;
    private readonly IPolicyExpressionParser _policyParser;
    private readonly IReadOnlyList<ISemanticQueryBackend> _backends;
    private readonly GatewayOptions? _gatewayOptions;
    private readonly IOptionsMonitor<GatewayOptions>? _gatewayOptionsMonitor;
    private readonly AnalyticsOptions _analyticsOptions;
    private readonly IWebSqlResultCache? _resultCache;
    private readonly IDataSourceTransportGate? _transportGate;
    private readonly IGovernedSqlExecutionService? _sqlExecutionService;
    private readonly TimeProvider _timeProvider;
    private readonly Autheris.Application.Security.IHitLStepUpEnforcer? _hitlStepUpEnforcer;
    private readonly IProtectionSnapshotProvider? _protectionProvider;

    [ActivatorUtilitiesConstructor]
    public SemanticMetricQueryService(
        ISemanticCatalogService catalogService,
        IGovernedAggregationService aggregationService,
        ITableMetadataRepository metadataRepository,
        IAuditLogRepository auditLogRepository,
        IAccessDecisionPoint pdp,
        IConsentRepository? consentRepository = null,
        IAuditWriter? auditWriter = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IPolicyExpressionParser? policyParser = null,
        ILogger<SemanticMetricQueryService>? logger = null,
        IEnumerable<ISemanticQueryBackend>? backends = null,
        IGovernedSqlExecutionService? sqlExecutionService = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IWebSqlResultCache? resultCache = null,
        IOptionsMonitor<GatewayOptions>? gatewayOptionsMonitor = null,
        IDataSourceTransportGate? transportGate = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        TimeProvider? timeProvider = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        IIndividualGrantLimits? individualGrantLimits = null)
    {
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        ArgumentNullException.ThrowIfNull(auditLogRepository);
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _gatewayOptions = gatewayOptions?.Value;
        _gatewayOptionsMonitor = gatewayOptionsMonitor;
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
        _resultCache = resultCache;
        _transportGate = transportGate;
        _tenancy = SemanticTenancy.FromOptions(gatewayOptions);
        _policyParser = policyParser ?? PolicyParserSetup.CreateParser();
        _catalogService = catalogService ?? throw new ArgumentNullException(nameof(catalogService));
        _aggregationService = aggregationService ?? throw new ArgumentNullException(nameof(aggregationService));
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _consentRepository = consentRepository ?? (metadataRepository as IConsentRepository);
        _pdp = pdp ?? throw new ArgumentNullException(nameof(pdp));
        _logger = logger;
        _auditWriter = auditWriter ?? new AuditWriter(auditLogRepository, NullLogger<AuditWriter>.Instance);
        _sqlExecutionService = sqlExecutionService;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _protectionProvider = protectionProvider;
        _backends = BuildBackends(backends, _aggregationService, sqlExecutionService, analyticsOptions, protectionProvider);
    }

    public SemanticMetricQueryService(
        ISemanticCatalogService catalogService,
        IGovernedAggregationService aggregationService,
        ITableMetadataRepository metadataRepository,
        IAccessDecisionPoint pdp,
        IConsentRepository? consentRepository = null,
        IAuditWriter? auditWriter = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        IPolicyExpressionParser? policyParser = null,
        ILogger<SemanticMetricQueryService>? logger = null,
        IEnumerable<ISemanticQueryBackend>? backends = null,
        IGovernedSqlExecutionService? sqlExecutionService = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IWebSqlResultCache? resultCache = null,
        IOptionsMonitor<GatewayOptions>? gatewayOptionsMonitor = null,
        IDataSourceTransportGate? transportGate = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        TimeProvider? timeProvider = null,
        Autheris.Application.Security.IHitLStepUpEnforcer? hitlStepUpEnforcer = null,
        IIndividualGrantLimits? individualGrantLimits = null)
    {
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        _hitlStepUpEnforcer = hitlStepUpEnforcer;
        _gatewayOptions = gatewayOptions?.Value;
        _gatewayOptionsMonitor = gatewayOptionsMonitor;
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
        _resultCache = resultCache;
        _transportGate = transportGate;
        _tenancy = SemanticTenancy.FromOptions(gatewayOptions);
        _policyParser = policyParser ?? PolicyParserSetup.CreateParser();
        _catalogService = catalogService ?? throw new ArgumentNullException(nameof(catalogService));
        _aggregationService = aggregationService ?? throw new ArgumentNullException(nameof(aggregationService));
        _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
        _consentRepository = consentRepository ?? (metadataRepository as IConsentRepository);
        _pdp = pdp ?? throw new ArgumentNullException(nameof(pdp));
        _logger = logger;
        _auditWriter = auditWriter ?? (metadataRepository is IAuditLogRepository repoAudit ? new AuditWriter(repoAudit, NullLogger<AuditWriter>.Instance) : null);
        _sqlExecutionService = sqlExecutionService;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _protectionProvider = protectionProvider;
        _backends = BuildBackends(backends, _aggregationService, sqlExecutionService, analyticsOptions, protectionProvider);
    }

    private static IReadOnlyList<ISemanticQueryBackend> BuildBackends(
        IEnumerable<ISemanticQueryBackend>? registered,
        IGovernedAggregationService aggregationService,
        IGovernedSqlExecutionService? sqlExecutionService,
        IOptions<AnalyticsOptions>? analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider)
    {
        var list = registered?.ToList() ?? [];
        if (!list.Any(b => b is DatabricksMetricViewSemanticBackend) && sqlExecutionService is not null)
        {
            list.Add(new DatabricksMetricViewSemanticBackend(sqlExecutionService, analyticsOptions, protectionProvider));
        }

        if (!list.Any(b => b is SqlEngineSemanticBackend))
        {
            var dbx = list.OfType<DatabricksMetricViewSemanticBackend>().FirstOrDefault();
            list.Add(new SqlEngineSemanticBackend(aggregationService, sqlExecutionService, dbx, analyticsOptions, protectionProvider));
        }

        return list.OrderByDescending(b => b.Priority).ToList();
    }

    public async Task<MetricQueryResult> QueryMetricsAsync(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (principal == null || principal.Identity?.IsAuthenticated != true)
        {
            throw new GatewayUnauthorizedException("Authentication is required to query semantic metrics.");
        }

        if (request.Metrics is not { Count: > 0 })
        {
            throw new ArgumentException("At least one metric name must be specified.", nameof(request));
        }

        var userSid = principal.GetUserSid()
            ?? throw new GatewayUnauthorizedException("No valid user SID in the authentication token.");
        if (request.TypedWhere is not null && request.Where is not null)
        {
            throw new ArgumentException("Specify either a typed filter or a text filter, not both.", nameof(request));
        }

        var preferredBackend = NormalizePreferredBackend(request.PreferredBackend);

        var tenantId = principal.GetTenantId();

        // A1-3: a caller without catalog standing (no tenant claim in Multi) gets the same answer as an unknown metric.
        var catalogTenant = _tenancy.ResolveCallerTenant(principal);

        var resolvedMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawName in request.Metrics)
        {
            if (string.IsNullOrWhiteSpace(rawName))
            {
                throw new ArgumentException("Metric name must not be empty.", nameof(request));
            }

            var metric = (catalogTenant is { } ct0 ? await _catalogService.GetMetricAsync(rawName.Trim(), ct0, ct).ConfigureAwait(false) : null)
                ?? throw new KeyNotFoundException($"Metric '{rawName}' was not found in the semantic catalog.");
            resolvedMetrics[metric.Name] = metric;
        }

        var catalogVersion = await _catalogService.GetManifestVersionAsync(catalogTenant!.Value, ct).ConfigureAwait(false);
        var allModels = await _catalogService.ListSemanticModelsAsync(catalogTenant.Value, ct).ConfigureAwait(false);
        var allCatalogMetricsList = await _catalogService.ListMetricsAsync(null, catalogTenant.Value, ct).ConfigureAwait(false);
        var catalogMetrics = allCatalogMetricsList.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in resolvedMetrics)
        {
            catalogMetrics[k] = v;
        }

        int? metricOrMeasureMinGroupSize = null;
        foreach (var metric in resolvedMetrics.Values)
        {
            ValidateTimeGranularities(metric, request.TimeGranularity, request.GroupBy, request.Where, allModels);
            ValidateRequestedDimensions(metric, request.GroupBy, allModels);

            if (metric.MinGroupSize.HasValue)
            {
                metricOrMeasureMinGroupSize = metricOrMeasureMinGroupSize.HasValue
                    ? Math.Max(metricOrMeasureMinGroupSize.Value, metric.MinGroupSize.Value)
                    : metric.MinGroupSize.Value;
            }
        }

        var evalPlan = SemanticMetricUnitPlanner.Plan(
            resolvedMetrics.Values.ToList(),
            allModels,
            catalogMetrics);

        EnsureTimeDimensionForOffsets(evalPlan, request.GroupBy, allModels);

        var filterColumns = request.Where?.ReferencedColumns;
        var filterGroupPlans = new List<(SemanticFilterExecutionGroup Group, SemanticJoinPlan JoinPlan)>(evalPlan.FilterGroups.Count);
        var allInvolvedModelsByName = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase);

        foreach (var fg in evalPlan.FilterGroups)
        {
            var fgJoinPlan = SemanticEntityJoinPlanner.BuildPlanForFilterGroup(
                fg,
                resolvedMetrics.Values.ToList(),
                allModels,
                evalPlan.AllDependencyMetrics,
                request.GroupBy,
                filterColumns);
            filterGroupPlans.Add((fg, fgJoinPlan));

            foreach (var mdl in fgJoinPlan.InvolvedModels)
            {
                allInvolvedModelsByName.TryAdd(mdl.Name, mdl);
            }
        }

        var primaryJoinPlan = filterGroupPlans[0].JoinPlan;
        var allInvolvedModels = allInvolvedModelsByName.Values.ToList();

        ValidateInvolvedModelTimeGranularities(
            evalPlan.AllDependencyMetrics.Values,
            allInvolvedModels,
            request.TimeGranularity,
            request.GroupBy,
            request.Where);

        foreach (var rm in evalPlan.AllRequiredMeasures.Values)
        {
            if (rm.Measure.MinGroupSize.HasValue)
            {
                metricOrMeasureMinGroupSize = metricOrMeasureMinGroupSize.HasValue
                    ? Math.Max(metricOrMeasureMinGroupSize.Value, rm.Measure.MinGroupSize.Value)
                    : rm.Measure.MinGroupSize.Value;
            }
        }

        var targetModel = primaryJoinPlan.AnchorModel;
        var resolvedTables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        foreach (var model in allInvolvedModels)
        {
            try
            {
                resolvedTables[model.Name] = await ResolveTableMetadataAsync(model, ct).ConfigureAwait(false);
            }
            catch (TableNotFoundException notFound)
            {
                // A missing backing table and a denied one are one indistinguishable error for the caller; the true reason stays in the audit.
                await RecordMetricAuditAsync(
                    tenantId,
                    userSid,
                    notFound.Table,
                    allowed: false,
                    resolvedMetrics.Keys.ToList(),
                    catalogVersion,
                    new Dictionary<string, object?>
                    {
                        ["is_allowed"] = false,
                        ["metrics"] = resolvedMetrics.Keys.ToArray(),
                        ["reasons"] = new[] { "Backing table not found." }
                    },
                    ct).ConfigureAwait(false);

                throw new GatewayForbiddenException(DeniedMessage);
            }
        }

        var tableMetadata = resolvedTables[targetModel.Name];
        var tableId = tableMetadata.Identifier;

        // Evaluate table consent OR metric/semantic-object consent for every involved model.
        var tableDecisions = new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase);
        bool anyMetricConsent = false;
        foreach (var model in allInvolvedModels)
        {
            var meta = resolvedTables[model.Name];
            var (modelDecision, modelMetricConsent) = await ResolveMetricAndTableDecisionCoreAsync(
                principal,
                userSid,
                tenantId,
                meta,
                resolvedMetrics.Values.ToList(),
                semanticModelName: model.Name,
                ct).ConfigureAwait(false);

            if (!modelDecision.IsAllowed)
            {
                await RecordMetricAuditAsync(
                    tenantId,
                    userSid,
                    meta.Identifier,
                    allowed: false,
                    resolvedMetrics.Keys.ToList(),
                    catalogVersion,
                    new Dictionary<string, object?>
                    {
                        ["is_allowed"] = false,
                        ["metrics"] = resolvedMetrics.Keys.ToArray(),
                        ["reasons"] = modelDecision.DeniedReasons
                    },
                    ct).ConfigureAwait(false);

                // Fixed message without metric names, table name or denial reasons (those are in the audit entry above).
                throw new GatewayForbiddenException(DeniedMessage);
            }

            tableDecisions[model.Name] = modelDecision;
            anyMetricConsent |= modelMetricConsent;
        }

        if (_hitlStepUpEnforcer is not null && !request.PlanOnly && allInvolvedModels.Count > 0)
        {
            var targets = allInvolvedModels
                .Select(m => new Autheris.Application.Security.HitLStepUpTableTarget(
                    resolvedTables[m.Name].Identifier,
                    tableDecisions[m.Name],
                    resolvedTables[m.Name]))
                .ToList();
            var payload = BuildStepUpPayload(request, preferredBackend);
            await _hitlStepUpEnforcer.EnforceAsync(
                new Autheris.Application.Security.HitLStepUpRequest(
                    Surface: "http:metrics",
                    Principal: principal,
                    TenantId: tenantId.Value,
                    RequesterSid: userSid.Value,
                    Tables: targets,
                    CanonicalPayload: payload),
                ct).ConfigureAwait(false);
        }

        // Re-validate every stored filter template (metric & input filters) against the live base tables so schema drift fails closed.
        EnsureStoredTemplatesStillParse(evalPlan.FilterValidations, allModels, resolvedTables);

        var requestWhere = request.TypedWhere is { } typed ? BuildTypedWhere(typed, tableMetadata, targetModel) : request.Where;
        var (executionWhere, postTimeWhereAst) = PartitionWhereForTimeWindowedEvaluation(
            requestWhere,
            evalPlan,
            request.GroupBy,
            allInvolvedModels,
            resolvedTables,
            tableDecisions);
        bool deferLimitToPostEval = postTimeWhereAst is not null || evalPlan.HasCumulativeMetrics || evalPlan.HasOffsetInputs;

        var preparedGroups = await BuildPreparedFilterGroupsAsync(
            principal,
            userSid,
            tenantId,
            request,
            preferredBackend,
            resolvedMetrics,
            allCatalogMetricsList,
            evalPlan,
            filterGroupPlans,
            allModels,
            resolvedTables,
            tableDecisions,
            anyMetricConsent,
            metricOrMeasureMinGroupSize,
            catalogVersion,
            executionWhere,
            deferLimitToPostEval,
            ct).ConfigureAwait(false);

        if (request.PlanOnly)
        {
            return await BuildPlanOnlyResultAsync(
                tenantId,
                catalogTenant.Value,
                request,
                resolvedMetrics,
                catalogVersion,
                allInvolvedModels,
                primaryJoinPlan,
                resolvedTables,
                tableDecisions,
                tableMetadata,
                evalPlan,
                preparedGroups,
                ct).ConfigureAwait(false);
        }

        var cacheTables = new Dictionary<string, TableMetadata>(resolvedTables, StringComparer.OrdinalIgnoreCase);
        foreach (var pg in preparedGroups)
        {
            if (pg.QueryPlan.SelectedMetricView is { } mv)
            {
                cacheTables[$"__mv_{mv.Table.Identifier}"] = mv.Table;
            }
        }

        var cachePlan = PlanResultCache(
            principal,
            tenantId,
            request,
            targetModel,
            allInvolvedModels,
            resolvedTables,
            tableDecisions,
            evalPlan,
            preparedGroups,
            catalogVersion,
            metricOrMeasureMinGroupSize,
            anyMetricConsent);
        var (cacheLookup, cachedBackendResult) = await LookupResultCacheAsync(cachePlan, cacheTables, ct).ConfigureAwait(false);

        SemanticBackendResult backendResult;
        bool servedFromCache = false;
        using (cacheLookup)
        {
            if (cachedBackendResult is not null)
            {
                backendResult = cachedBackendResult;
                servedFromCache = true;
            }
            else
            {
                try
                {
                    backendResult = await ExecutePreparedFilterGroupsAsync(
                        principal,
                        tenantId,
                        request,
                        allModels,
                        preparedGroups,
                        ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    await RecordMetricAuditAsync(
                        tenantId,
                        userSid,
                        tableId,
                        allowed: false,
                        resolvedMetrics.Keys.ToList(),
                        catalogVersion,
                        new Dictionary<string, object?>
                        {
                            ["is_allowed"] = false,
                            ["metrics"] = resolvedMetrics.Keys.ToArray(),
                            ["reasons"] = new[] { ex.Message }
                        },
                        ct).ConfigureAwait(false);
                    throw;
                }

                await CommitResultCacheAsync(cachePlan, cacheLookup, backendResult, ct).ConfigureAwait(false);
            }
        }

        var baseGroups = backendResult.Groups;
        if (evalPlan.HasOffsetInputs && postTimeWhereAst is not null && backendResult.Metadata.MinimumGroupSize <= 1)
        {
            baseGroups = await AugmentWithTimeSpineOrOffsetTargetsAsync(
                baseGroups,
                principal,
                tenantId,
                catalogTenant.Value,
                evalPlan,
                postTimeWhereAst,
                requestWhere?.Parameters,
                request.GroupBy,
                request.TimeGranularity,
                allInvolvedModels,
                ct).ConfigureAwait(false);
        }

        // Enrich each group row and totals row in topological dependency order using exact filter-scoped slots.
        var (enrichedGroups, enrichedTotals) = SemanticMetricEvaluator.EnrichRowsWithPlan(
            baseGroups,
            backendResult.Totals,
            evalPlan,
            allInvolvedModels,
            request.GroupBy,
            request.TimeGranularity);

        if (postTimeWhereAst is not null)
        {
            enrichedGroups = ApplyPostTimeWhereFilter(
                enrichedGroups,
                postTimeWhereAst,
                requestWhere?.Parameters,
                request.GroupBy,
                allInvolvedModels);
            enrichedTotals = null;
        }

        enrichedGroups = StripInternalSlots(enrichedGroups);
        enrichedTotals = enrichedTotals is not null ? StripInternalSlotsFromRow(enrichedTotals) : null;

        var resultMetadata = backendResult.Metadata;
        if (filterGroupPlans.Count > 1 || deferLimitToPostEval || request.OrderBy is { Count: > 0 } || request.Limit is > 0)
        {
            int effectiveMaxGroups = GovernedAggregationService.ResolveMaxGroupsCap(_analyticsOptions);
            int? effectiveLimit = request.Limit.HasValue ? Math.Min(request.Limit.Value, effectiveMaxGroups) : null;
            (enrichedGroups, bool postLimitTruncated) = ApplyPostMergeOrderAndLimit(enrichedGroups, request.OrderBy, effectiveLimit);
            if (postLimitTruncated)
            {
                resultMetadata = resultMetadata with { Truncated = true };
            }
        }

        string manifestVersion = resolvedMetrics.Values
            .Select(m => m.Version)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))
            ?? catalogVersion
            ?? "1.0";

        var selectedMetricViews = preparedGroups
            .Where(pg => pg.QueryPlan.SelectedMetricView is not null)
            .Select(pg => pg.QueryPlan.SelectedMetricView!.Table.Identifier.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        int totalJoins = filterGroupPlans.Sum(p => p.JoinPlan.Joins.Count);
        var auditDetails = new Dictionary<string, object?>
        {
            ["is_allowed"] = true,
            ["metrics"] = resolvedMetrics.Keys.ToArray(),
            ["manifest_version"] = manifestVersion,
            ["semantic_model"] = targetModel.Name,
            ["semantic_models"] = allInvolvedModels.Select(m => m.Name).ToArray(),
            ["joins_count"] = totalJoins,
            ["backend"] = backendResult.BackendName,
            ["enforcement"] = backendResult.EnforcementMode,
            ["metric_views"] = selectedMetricViews,
            ["group_by"] = request.GroupBy ?? Array.Empty<string>(),
            ["time_granularity"] = request.TimeGranularity,
            ["minimum_group_size"] = backendResult.Metadata.MinimumGroupSize,
            ["min_group_size_source"] = backendResult.Metadata.MinimumGroupSizeSource.ToString().ToLowerInvariant(),
            ["suppressed"] = backendResult.Metadata.Suppressed,
            ["suppressed_groups_count"] = backendResult.Metadata.SuppressedGroupsCount,
            ["suppressed_rows_count"] = backendResult.Metadata.SuppressedRowsCount,
            ["metric_scoped_consent"] = anyMetricConsent
        };
        AddResultCacheAuditFields(auditDetails, cachePlan, cacheLookup, servedFromCache);

        await RecordMetricAuditAsync(
            tenantId,
            userSid,
            tableId,
            allowed: true,
            resolvedMetrics.Keys.ToList(),
            manifestVersion,
            auditDetails,
            ct).ConfigureAwait(false);

        var aggregateSelections = BuildValueKindSelections(evalPlan.AllRequiredMeasures, resolvedMetrics.Values, resolvedTables);
        var factsTenant = string.IsNullOrWhiteSpace(tenantId.Value) ? catalogTenant.Value : tenantId;
        var datasetFacts = allInvolvedModels
            .Select(model => DatasetAccessFacts.From(
                SemanticVirtualTables.IdentifierFor(factsTenant, model.Name),
                [],
                tableDecisions[model.Name]))
            .ToList();

        return new MetricQueryResult(
            Metrics: resolvedMetrics.Keys.ToList(),
            ManifestVersion: manifestVersion,
            Groups: enrichedGroups,
            Totals: enrichedTotals,
            Metadata: resultMetadata,
            MetricDefinitions: resolvedMetrics.ToDictionary(kv => kv.Key, kv => MetricDefinitionSummary.From(kv.Value), StringComparer.OrdinalIgnoreCase))
        {
            MetricValueKinds = ComputeMetricValueKinds(resolvedMetrics.Values, aggregateSelections, tableMetadata),
            DimensionValueKinds = ComputeDimensionValueKinds(request.GroupBy, primaryJoinPlan, resolvedTables),
            Backend = backendResult.BackendName,
            Enforcement = backendResult.EnforcementMode,
            DatasetFacts = datasetFacts
        };
    }

    private static List<AggregateSelection> BuildValueKindSelections(
        IReadOnlyDictionary<string, ResolvedSemanticMeasure> requiredMeasures,
        IEnumerable<DbtMetric> resolvedMetrics,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables)
    {
        var list = new List<AggregateSelection>();
        foreach (var (measureName, rm) in requiredMeasures)
        {
            var aggFunc = ParseAggregateFunction(rm.Measure.Aggregation);
            var targetCol = ResolveMeasureColumn(rm.Measure, aggFunc, resolvedTables[rm.Model.Name]);
            list.Add(new AggregateSelection(aggFunc, targetCol, measureName));
        }

        foreach (var metric in resolvedMetrics)
        {
            if (IsSimpleOrCumulative(metric.Type) && metric.Measures.Count == 1 &&
                requiredMeasures.TryGetValue(metric.Measures[0], out var rm) &&
                !list.Any(a => string.Equals(a.EffectiveAlias, metric.Name, StringComparison.OrdinalIgnoreCase)))
            {
                var aggFunc = ParseAggregateFunction(rm.Measure.Aggregation);
                var targetCol = ResolveMeasureColumn(rm.Measure, aggFunc, resolvedTables[rm.Model.Name]);
                list.Add(new AggregateSelection(aggFunc, targetCol, metric.Name));
            }
        }

        return list;
    }

    private void EnsureStoredTemplatesStillParse(
        IReadOnlyList<(DbtSemanticModel AnchorModel, string RawFilter)> validations,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables)
    {
        foreach (var (anchorModel, rawFilter) in validations)
        {
            if (string.IsNullOrWhiteSpace(rawFilter))
            {
                continue;
            }

            if (!resolvedTables.TryGetValue(anchorModel.Name, out var anchorTable))
            {
                throw new AggregationColumnUnavailableException();
            }

            var cleanedResult = SemanticDbtFilterTemplate.CleanAndResolve(rawFilter, anchorModel, allModels);
            if (cleanedResult.HasUnreachableReference)
            {
                throw new AggregationColumnUnavailableException();
            }

            List<TableMetadata>? additionalTables = null;
            if (cleanedResult.ReferencedModels.Count > 0)
            {
                additionalTables = new List<TableMetadata>(cleanedResult.ReferencedModels.Count);
                foreach (var refModel in cleanedResult.ReferencedModels)
                {
                    if (!resolvedTables.TryGetValue(refModel.Name, out var refTable))
                    {
                        throw new AggregationColumnUnavailableException();
                    }

                    additionalTables.Add(refTable);
                }
            }

            try
            {
                if (!SemanticManifestValidator.IsSafeTemplateText(cleanedResult.CleanedSql))
                {
                    throw new PolicyParseException("The filter template is not valid.");
                }

                SemanticManifestValidator.TemplateParser.Parse(_policyParser, cleanedResult.CleanedSql, anchorTable, additionalTables);
            }
            catch (Exception ex) when (ex is PolicyParseException or ArgumentException or InvalidOperationException)
            {
                // Same fixed error as an unavailable column: the stored template names something the base table no longer offers.
                throw new AggregationColumnUnavailableException();
            }
        }
    }

    private static TableFilterClause BuildTypedWhere(TreeFilter typed, TableMetadata table, DbtSemanticModel? model = null)
    {
        ColumnRef? Resolve(string name)
        {
            var physName = model is not null ? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(model, SemanticEntityJoinPlanner.StripEntityPrefix(name)) : name;
            var column = table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, physName, StringComparison.OrdinalIgnoreCase))
                ?? table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));
            return column is null ? null : new ColumnRef(column.ColumnName, ColumnValueKinds.FromDataType(column.DataType), ColumnValueKinds.IsDateOnly(column.DataType));
        }

        EnsureDeclaredKindsMatch(typed, Resolve);
        return TreeFilterClauseBuilder.Build(typed, Resolve);
    }

    /// <summary>A leaf that declares a value kind must fit the resolved column kind (METRIC_FILTER_INVALID); an unknown column is left to the builder.</summary>
    private static void EnsureDeclaredKindsMatch(TreeFilter filter, Func<string, ColumnRef?> resolve)
    {
        switch (filter)
        {
            case TreeAndFilter and:
                foreach (var item in and.Items) EnsureDeclaredKindsMatch(item, resolve);
                break;
            case TreeOrFilter or:
                foreach (var item in or.Items) EnsureDeclaredKindsMatch(item, resolve);
                break;
            case TreeNotFilter not:
                EnsureDeclaredKindsMatch(not.Item, resolve);
                break;
            case TreeComparison { DeclaredKind: { } declared } leaf when resolve(leaf.Column) is { } column:
                if (!DeclaredKindFits(declared, column.Kind))
                {
                    throw new MetricFilterInvalidException();
                }

                break;
        }
    }

    private static bool DeclaredKindFits(ColumnValueKind declared, ColumnValueKind column) =>
        declared == column ||
        (declared is ColumnValueKind.Int or ColumnValueKind.Long && column is ColumnValueKind.Int or ColumnValueKind.Long or ColumnValueKind.Decimal or ColumnValueKind.Float) ||
        (declared is ColumnValueKind.Decimal or ColumnValueKind.Float && column is ColumnValueKind.Decimal or ColumnValueKind.Float);

    private static AggregateValueKind ToAggregateKind(ColumnValueKind kind) => kind switch
    {
        ColumnValueKind.Int or ColumnValueKind.Long => AggregateValueKind.Int,
        ColumnValueKind.Decimal => AggregateValueKind.Decimal,
        ColumnValueKind.Float => AggregateValueKind.Float,
        ColumnValueKind.Boolean => AggregateValueKind.Boolean,
        ColumnValueKind.DateTime => AggregateValueKind.DateTime,
        _ => AggregateValueKind.String
    };

    private static ColumnValueKind? ColumnKind(string? name, TableMetadata table)
    {
        var column = string.IsNullOrWhiteSpace(name)
            ? null
            : table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));
        return column is null ? null : ColumnValueKinds.FromDataType(column.DataType);
    }

    private static AggregateValueKind SelectionKind(AggregateSelection selection, TableMetadata table)
    {
        var column = ColumnKind(selection.Column, table);
        return selection.Function switch
        {
            AggregateFunction.Count or AggregateFunction.CountDistinct => AggregateValueKind.Int,
            AggregateFunction.Avg => AggregateValueKind.Decimal,
            AggregateFunction.Sum => column is ColumnValueKind.Int or ColumnValueKind.Long
                ? AggregateValueKind.Int
                : column is ColumnValueKind.Float ? AggregateValueKind.Float : AggregateValueKind.Decimal,
            _ => column is { } k ? ToAggregateKind(k) : AggregateValueKind.Decimal
        };
    }

    /// <summary>Static kinds per requested metric (so a NULL value still has a kind): counts are INT, ratio and derived metrics are DECIMAL.</summary>
    private static IReadOnlyDictionary<string, AggregateValueKind> ComputeMetricValueKinds(
        IEnumerable<DbtMetric> metrics,
        IReadOnlyList<AggregateSelection> selections,
        TableMetadata table)
    {
        var result = new Dictionary<string, AggregateValueKind>(StringComparer.OrdinalIgnoreCase);
        foreach (var metric in metrics)
        {
            if (IsSimpleOrCumulative(metric.Type) && (metric.Measures.Count >= 1 || metric.AggregationParams is not null))
            {
                var selection = selections.FirstOrDefault(a => string.Equals(a.EffectiveAlias, metric.Name, StringComparison.OrdinalIgnoreCase))
                    ?? (metric.Measures.Count >= 1
                        ? selections.FirstOrDefault(a => string.Equals(a.EffectiveAlias, metric.Measures[0], StringComparison.OrdinalIgnoreCase))
                        : null);
                result[metric.Name] = selection is null ? AggregateValueKind.Decimal : SelectionKind(selection, table);
            }
            else
            {
                result[metric.Name] = AggregateValueKind.Decimal;
            }
        }

        return result;
    }

    private static IReadOnlyDictionary<string, AggregateValueKind> ComputeDimensionValueKinds(
        IReadOnlyList<string>? groupBy,
        SemanticJoinPlan joinPlan,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables)
    {
        var result = new Dictionary<string, AggregateValueKind>(StringComparer.OrdinalIgnoreCase);
        var modelsByName = joinPlan.InvolvedModels.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var name in groupBy ?? [])
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(name, joinPlan.InvolvedModels, out var timeRef) && timeRef is not null)
            {
                var timeOwnerName = timeRef.IsMetricTime
                    ? joinPlan.AnchorModel.Name
                    : joinPlan.DimensionToModel.TryGetValue(name, out var tqm) ? tqm
                    : joinPlan.DimensionToModel.TryGetValue(timeRef.BaseDimensionName, out var tlm) ? tlm
                    : joinPlan.AnchorModel.Name;
                var timeOwnerModel = modelsByName.TryGetValue(timeOwnerName, out var tmdl) ? tmdl : joinPlan.AnchorModel;
                var timeDim = timeRef.IsMetricTime
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(timeOwnerModel)
                    : timeOwnerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                var tPhys = timeDim?.ColumnExpr ?? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(timeOwnerModel, timeRef.BaseDimensionName);
                var tOwnerTable = resolvedTables.TryGetValue(timeOwnerName, out var ttbl) ? ttbl : resolvedTables[joinPlan.AnchorModel.Name];
                result[name] = ColumnKind(tPhys, tOwnerTable) is { } tKind ? ToAggregateKind(tKind) : AggregateValueKind.DateTime;
                continue;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(name);
            var ownerName = joinPlan.DimensionToModel.TryGetValue(name, out var qm) ? qm
                : joinPlan.DimensionToModel.TryGetValue(leaf, out var lm) ? lm
                : joinPlan.AnchorModel.Name;
            var ownerModel = modelsByName.TryGetValue(ownerName, out var mdl) ? mdl : joinPlan.AnchorModel;
            var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);
            var ownerTable = resolvedTables.TryGetValue(ownerName, out var tbl) ? tbl : resolvedTables[joinPlan.AnchorModel.Name];
            result[name] = ColumnKind(physCol, ownerTable) is { } kind ? ToAggregateKind(kind)
                : ColumnKind(leaf, ownerTable) is { } fallbackKind ? ToAggregateKind(fallbackKind)
                : AggregateValueKind.String;
        }

        return result;
    }

    private static void ValidateRequestedDimensions(
        DbtMetric metric,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (groupBy is not { Count: > 0 } || metric.Dimensions.Count == 0)
        {
            return;
        }

        var modelDims = allModels
            .SelectMany(m => m.Dimensions.Select(d => d.Name).Concat(m.Entities.Select(e => e.Name)))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var dim in groupBy)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, allModels, out var timeRef) && timeRef is not null)
            {
                if (timeRef.IsMetricTime && allModels.Any(m => SemanticTimeGrainHelper.ResolveTimeDimensionForModel(m, metric) is not null))
                {
                    continue;
                }

                if (!timeRef.IsMetricTime &&
                    (metric.Dimensions.Contains(timeRef.QualifiedBaseName, StringComparer.OrdinalIgnoreCase) ||
                     metric.Dimensions.Contains(timeRef.BaseDimensionName, StringComparer.OrdinalIgnoreCase) ||
                     modelDims.Contains(timeRef.BaseDimensionName)))
                {
                    continue;
                }
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            if (!metric.Dimensions.Contains(dim, StringComparer.OrdinalIgnoreCase) &&
                !metric.Dimensions.Contains(leaf, StringComparer.OrdinalIgnoreCase) &&
                !modelDims.Contains(dim) &&
                !modelDims.Contains(leaf))
            {
                throw new ArgumentException(
                    $"Dimension '{dim}' is not declared on metric '{metric.Name}'. Declared dimensions: {string.Join(", ", metric.Dimensions)}.",
                    nameof(groupBy));
            }
        }
    }

    public static (DbtSemanticModel Model, List<DbtMeasure> Measures) ResolveModelAndMeasures(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (allModels.Count == 0)
        {
            throw new InvalidOperationException($"Cannot resolve metric '{metric.Name}' because no semantic models are registered in the catalog.");
        }

        if (metric.AggregationParams is { } aggParams)
        {
            var aggModel = allModels.FirstOrDefault(m => string.Equals(m.Name, aggParams.SemanticModel, StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException($"Metric '{metric.Name}' references unknown semantic model '{aggParams.SemanticModel}'.");
            return (aggModel, [new DbtMeasure(metric.Name, aggParams.Aggregation, aggParams.Expr, metric.Description, metric.Unit, metric.MinGroupSize)]);
        }

        DbtSemanticModel? matchedModel = null;
        if (metric.Meta.TryGetValue("model", out var metaModel) || metric.Meta.TryGetValue("semantic_model", out metaModel))
        {
            matchedModel = allModels.FirstOrDefault(m => string.Equals(m.Name, metaModel, StringComparison.OrdinalIgnoreCase));
        }

        var measureNames = new List<string>(metric.Measures);
        if (measureNames.Count == 0 && !string.IsNullOrWhiteSpace(metric.TypeParams))
        {
            foreach (var model in allModels)
            {
                foreach (var ms in model.Measures)
                {
                    if (ContainsIdentifier(metric.TypeParams, ms.Name) && !measureNames.Contains(ms.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        measureNames.Add(ms.Name);
                    }
                }
            }
        }

        if (matchedModel == null)
        {
            matchedModel = allModels.FirstOrDefault(m =>
                measureNames.All(req => m.Measures.Any(ms => string.Equals(ms.Name, req, StringComparison.OrdinalIgnoreCase))))
                ?? allModels.FirstOrDefault(m =>
                    measureNames.Any(req => m.Measures.Any(ms => string.Equals(ms.Name, req, StringComparison.OrdinalIgnoreCase))))
                ?? allModels[0];
        }

        var resolvedMeasures = new List<DbtMeasure>();
        foreach (var mName in measureNames)
        {
            var found = matchedModel.Measures.FirstOrDefault(ms => string.Equals(ms.Name, mName, StringComparison.OrdinalIgnoreCase))
                ?? allModels.SelectMany(m => m.Measures).FirstOrDefault(ms => string.Equals(ms.Name, mName, StringComparison.OrdinalIgnoreCase));

            if (found != null)
            {
                resolvedMeasures.Add(found);
            }
            else
            {
                resolvedMeasures.Add(new DbtMeasure(mName, "sum", mName, null));
            }
        }

        if (resolvedMeasures.Count == 0)
        {
            throw new ArgumentException($"Metric '{metric.Name}' does not reference any resolvable measure.");
        }

        return (matchedModel, resolvedMeasures);
    }

    private async Task<TableMetadata> ResolveTableMetadataAsync(DbtSemanticModel model, CancellationToken ct)
    {
        var resolver = new Autheris.Application.Catalog.Semantic.SemanticBaseTableResolver(_metadataRepository);
        return await resolver.TryResolveAsync(model, isVisible: null, ct).ConfigureAwait(false)
            ?? throw new TableNotFoundException(Autheris.Application.Catalog.Semantic.SemanticBaseTableResolver.Candidates(model).FirstOrDefault());
    }
}
