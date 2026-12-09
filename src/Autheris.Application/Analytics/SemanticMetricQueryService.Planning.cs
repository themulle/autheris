namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;

public sealed partial class SemanticMetricQueryService : ISemanticMetricAccessEvaluator
{
    /// <summary>
    /// The requested metrics resolved and planned: every ratio and derived metric expanded to its input metrics and measures, and the
    /// semantic models the evaluation reads (measure owners and joined dimension models).
    /// </summary>
    private sealed record PlannedMetricQuery(
        Sid UserSid,
        TenantId TenantId,
        TenantId CatalogTenant,
        string? PreferredBackend,
        Dictionary<string, DbtMetric> ResolvedMetrics,
        string CatalogVersion,
        IReadOnlyList<DbtSemanticModel> AllModels,
        IReadOnlyList<DbtMetric> AllCatalogMetrics,
        SemanticMetricEvaluationPlan EvalPlan,
        List<(SemanticFilterExecutionGroup Group, SemanticJoinPlan JoinPlan)> FilterGroupPlans,
        List<DbtSemanticModel> InvolvedModels,
        IReadOnlyList<DbtMetric> InputMetrics,
        int? MinGroupSize);

    /// <inheritdoc />
    public async Task<SemanticMetricAccessEvaluation> EvaluateAccessAsync(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        CancellationToken ct = default)
    {
        var planned = await PlanMetricQueryAsync(principal, request, ct).ConfigureAwait(false);
        var requested = planned.ResolvedMetrics.Values.ToList();

        // Every backing table resolves before any decision, as in the query; a missing one throws and is answered like an unknown metric.
        var metas = new List<TableMetadata>(planned.InvolvedModels.Count);
        foreach (var model in planned.InvolvedModels)
        {
            metas.Add(await ResolveTableMetadataAsync(model, ct).ConfigureAwait(false));
        }

        var tables = new List<SemanticMetricTableAccess>(planned.InvolvedModels.Count);
        for (var i = 0; i < planned.InvolvedModels.Count; i++)
        {
            var model = planned.InvolvedModels[i];
            var meta = metas[i];
            var (decision, _) = await ResolveMetricAndTableDecisionCoreAsync(
                principal,
                planned.UserSid,
                planned.TenantId,
                meta,
                requested,
                planned.InputMetrics,
                semanticModelName: model.Name,
                ct).ConfigureAwait(false);
            tables.Add(new SemanticMetricTableAccess(meta, decision));
            if (!decision.IsAllowed)
            {
                // The query stops at the first denied model as well.
                break;
            }
        }

        return new SemanticMetricAccessEvaluation(tables);
    }

    private async Task<PlannedMetricQuery> PlanMetricQueryAsync(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        CancellationToken ct)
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

        var inputMetrics = evalPlan.AllDependencyMetrics.Values
            .Where(m => !resolvedMetrics.ContainsKey(m.Name))
            .ToList();

        return new PlannedMetricQuery(
            userSid,
            tenantId,
            catalogTenant.Value,
            preferredBackend,
            resolvedMetrics,
            catalogVersion,
            allModels,
            allCatalogMetricsList,
            evalPlan,
            filterGroupPlans,
            allInvolvedModels,
            inputMetrics,
            metricOrMeasureMinGroupSize);
    }
}
