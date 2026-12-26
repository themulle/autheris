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

        var hasStanding = Autheris.Application.Catalog.Semantic.SemanticCatalogScope.HasStanding(principal);
        var resolvedMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawName in request.Metrics)
        {
            if (string.IsNullOrWhiteSpace(rawName))
            {
                throw new ArgumentException("Metric name must not be empty.", nameof(request));
            }

            // A caller without catalog standing (no SID) gets the same answer as an unknown metric.
            var metric = (hasStanding ? await _catalogService.GetMetricAsync(rawName.Trim(), ct).ConfigureAwait(false) : null)
                ?? throw new KeyNotFoundException($"Metric '{rawName}' was not found in the semantic catalog.");
            resolvedMetrics[metric.Name] = metric;
        }

        var catalogVersion = await _catalogService.GetManifestVersionAsync(ct).ConfigureAwait(false);
        var allModels = await _catalogService.ListSemanticModelsAsync(ct).ConfigureAwait(false);
        var allCatalogMetricsList = await _catalogService.ListMetricsAsync(null, ct).ConfigureAwait(false);
        var catalogMetrics = allCatalogMetricsList.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in resolvedMetrics)
        {
            catalogMetrics[k] = v;
        }

        try
        {
            return BuildPlannedQuery(request, userSid, preferredBackend, resolvedMetrics, catalogVersion, allModels, allCatalogMetricsList, catalogMetrics);
        }
        catch (Exception ex) when (ex is ArgumentException or GatewayInvalidQueryException or InvalidOperationException or KeyNotFoundException)
        {
            // What is wrong with the shape of a request is told only to a caller who may read the metrics; for anybody else the answer is
            // the one of a metric that does not exist.
            await EnsureMetricsReadableAsync(principal, userSid, resolvedMetrics, allModels, catalogMetrics, catalogVersion, ct).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Decides the access to the models the metrics themselves are computed from, without the group-by and filter names of a request.</summary>
    private async Task EnsureMetricsReadableAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        Dictionary<string, DbtMetric> resolvedMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        Dictionary<string, DbtMetric> catalogMetrics,
        string catalogVersion,
        CancellationToken ct)
    {
        // Audited like the denial of a request with a valid shape.
        async Task<GatewayForbiddenException> DeniedAsync(TableIdentifier table, IReadOnlyList<string> reasons)
        {
            string[] names = [.. resolvedMetrics.Keys];
            await RecordMetricAuditAsync(
                userSid, table, allowed: false, names, catalogVersion,
                new Dictionary<string, object?> { ["is_allowed"] = false, ["metrics"] = names, ["reasons"] = reasons }, ct).ConfigureAwait(false);
            return new GatewayForbiddenException(DeniedMessage);
        }

        List<DbtMetric> requested = [.. resolvedMetrics.Values];
        SemanticMetricEvaluationPlan plan;
        try
        {
            plan = SemanticMetricUnitPlanner.Plan(requested, allModels, catalogMetrics);
        }
        catch (Exception ex) when (ex is ArgumentException or GatewayInvalidQueryException or InvalidOperationException or KeyNotFoundException)
        {
            throw new GatewayForbiddenException(DeniedMessage);
        }

        var inputs = plan.AllDependencyMetrics.Values.Where(m => !resolvedMetrics.ContainsKey(m.Name)).ToList();
        foreach (var model in plan.AllRequiredMeasures.Values.Select(static m => m.Model).DistinctBy(static m => m.Name, StringComparer.OrdinalIgnoreCase))
        {
            TableMetadata table;
            try
            {
                table = await ResolveTableMetadataAsync(model, ct).ConfigureAwait(false);
            }
            catch (TableNotFoundException notFound)
            {
                throw await DeniedAsync(notFound.Table, ["Backing table not found."]).ConfigureAwait(false);
            }

            var (decision, _) = await ResolveMetricAndTableDecisionCoreAsync(
                principal, userSid, table, requested, inputs, semanticModelName: model.Name, ct).ConfigureAwait(false);
            if (!decision.IsAllowed)
            {
                throw await DeniedAsync(table.Identifier, decision.DeniedReasons).ConfigureAwait(false);
            }
        }
    }

    private static PlannedMetricQuery BuildPlannedQuery(
        MetricQueryRequest request,
        Sid userSid,
        string? preferredBackend,
        Dictionary<string, DbtMetric> resolvedMetrics,
        string catalogVersion,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<DbtMetric> allCatalogMetricsList,
        Dictionary<string, DbtMetric> catalogMetrics)
    {
        int? metricOrMeasureMinGroupSize = null;
        foreach (var metric in resolvedMetrics.Values)
        {
            SemanticTimeConditionRules.ValidateTimeGranularities(metric, request.TimeGranularity, request.GroupBy, request.Where, allModels);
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
            catalogMetrics,
            splitByTimeDimension: UsesMetricTime(request, allModels));

        SemanticTimeConditionRules.EnsureTimeDimensionForOffsets(evalPlan, request.GroupBy, allModels);
        SemanticTimeConditionRules.EnsureCumulativeMetricsComputable(evalPlan, request.GroupBy, allModels, request.TimeGranularity);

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

        SemanticTimeConditionRules.ValidateInvolvedModelTimeGranularities(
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

    private static bool UsesMetricTime(MetricQueryRequest request, IReadOnlyList<DbtSemanticModel> allModels)
    {
        IEnumerable<string> names = request.GroupBy ?? [];
        if (request.Where is { } where)
        {
            names = names.Concat(where.ReferencedColumns);
            if (!string.IsNullOrWhiteSpace(where.SqlPredicate))
            {
                names = names.Concat(SemanticSqlColumnQualifier.ExtractColumnIdentifiers(where.SqlPredicate));
            }
        }

        return names.Any(n => SemanticTimeGrainHelper.TryParseDimensionRef(n, allModels, out var tr) && tr is { IsMetricTime: true });
    }
}
