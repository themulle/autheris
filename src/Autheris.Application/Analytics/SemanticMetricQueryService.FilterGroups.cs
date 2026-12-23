namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class SemanticMetricQueryService
{
    internal sealed record PreparedFilterGroup(
        SemanticFilterExecutionGroup Group,
        SemanticQueryPlan QueryPlan,
        ISemanticQueryBackend Backend);

    private async Task<IReadOnlyList<PreparedFilterGroup>> BuildPreparedFilterGroupsAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        MetricQueryRequest request,
        string? preferredBackend,
        IReadOnlyDictionary<string, DbtMetric> resolvedMetrics,
        IReadOnlyList<DbtMetric> allCatalogMetrics,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<(SemanticFilterExecutionGroup Group, SemanticJoinPlan JoinPlan)> filterGroupPlans,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        bool anyMetricConsent,
        int? metricOrMeasureMinGroupSize,
        string catalogVersion,
        TableFilterClause? requestWhere,
        bool deferLimitToPostEval,
        CancellationToken ct)
    {
        var groupByDims = request.GroupBy ?? Array.Empty<string>();
        bool singleFilterGroup = filterGroupPlans.Count == 1;
        var prepared = new List<PreparedFilterGroup>(filterGroupPlans.Count);
        var mvDiscoveryCache = new MetricViewDiscoveryCache();

        foreach (var (fg, plannedJoin) in filterGroupPlans)
        {
            var fgJoin = fg.TimeDimension is { } legTime ? ApplyLegTimeDimension(plannedJoin, legTime) : plannedJoin;
            var fgWhere = CombineRawFiltersWithWhere(
                fg.RawFilters,
                requestWhere,
                fgJoin.AnchorModel,
                allModels,
                resolvedTables,
                preserveEntityPrefixForCrossModel: fgJoin.Joins.Count > 0);

            IReadOnlyList<DbtMetric> fgRequestedMetrics;
            if (singleFilterGroup)
            {
                fgRequestedMetrics = resolvedMetrics.Values.ToList();
            }
            else
            {
                var fgMetrics = fg.Units
                    .Where(u => u.SourceMetric is not null)
                    .Select(u => u.SourceMetric!)
                    .DistinctBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                fgRequestedMetrics = fgMetrics.Count > 0 ? fgMetrics : resolvedMetrics.Values.ToList();
            }

            var measureToSourceMetric = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
            foreach (var unit in fg.Units)
            {
                if (unit.SourceMetric is not null)
                {
                    measureToSourceMetric[unit.Measure.Name] = unit.SourceMetric;
                }
            }

            var mvCandidates = await ResolveMetricViewCandidatesAsync(
                principal,
                userSid,
                fgJoin,
                fgRequestedMetrics,
                allCatalogMetrics,
                allModels,
                resolvedTables,
                tableDecisions,
                preferredBackend,
                mvDiscoveryCache,
                ct).ConfigureAwait(false);

            var modelCatalogMetrics = CollectCatalogMetricsForModel(fgJoin.AnchorModel, fgRequestedMetrics, allCatalogMetrics);

            var plan = BuildSemanticQueryPlan(
                fgJoin,
                fgRequestedMetrics,
                evalPlan.AllDependencyMetrics,
                resolvedTables,
                groupByDims,
                request.TimeGranularity,
                fgWhere,
                orderBy: singleFilterGroup ? request.OrderBy : null,
                limit: singleFilterGroup && !deferLimitToPostEval ? request.Limit : null,
                metricOrMeasureMinGroupSize,
                request.SmallGroupStrategyOverride,
                tableDecisions,
                anyMetricConsent,
                catalogVersion,
                preferredBackend,
                measureToSourceMetric,
                mvCandidates,
                modelCatalogMetrics);

            var backend = SelectBackendForPlan(plan, preferredBackend);
            if (backend is DatabricksMetricViewSemanticBackend &&
                MetricViewRoutingPlanner.TrySelectCandidate(plan, _analyticsOptions.Privacy.DefaultMinGroupSize, out var selectedMapping) &&
                selectedMapping is not null)
            {
                var selectedCandidate = mvCandidates.FirstOrDefault(c => c.Table.Identifier == selectedMapping.Table.Identifier)
                    ?? new MetricViewCandidate(selectedMapping.Table, selectedMapping.Decision, IsConsistent: true, []);
                plan = plan with { SelectedMetricView = selectedCandidate };
            }

            prepared.Add(new PreparedFilterGroup(fg, plan, backend));
        }

        return prepared;
    }

    private ISemanticQueryBackend SelectBackendForPlan(SemanticQueryPlan plan, string? preferredBackend)
    {
        if (string.Equals(preferredBackend, SemanticBackendKind.DatabricksMetricView, StringComparison.OrdinalIgnoreCase))
        {
            return _backends.OfType<DatabricksMetricViewSemanticBackend>().FirstOrDefault(b => b.CanHandle(plan))
                ?? throw new GatewayInvalidQueryException(
                    "The requested semantic backend 'databricks_metric_view' cannot serve this query.",
                    "SEMANTIC_BACKEND_UNAVAILABLE");
        }

        if (string.Equals(preferredBackend, SemanticBackendKind.SqlEngine, StringComparison.OrdinalIgnoreCase))
        {
            return _backends.FirstOrDefault(b => b is not DatabricksMetricViewSemanticBackend && b.CanHandle(plan))
                ?? throw new GatewayInvalidQueryException(
                    "The requested semantic backend 'sql_engine' cannot serve this query.",
                    "SEMANTIC_BACKEND_UNAVAILABLE");
        }

        return _backends.FirstOrDefault(b => b.CanHandle(plan))
            ?? throw new InvalidOperationException("No semantic query backend is available to execute the query plan.");
    }

    private static async Task<SemanticBackendResult> ExecutePreparedFilterGroupsAsync(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyList<PreparedFilterGroup> preparedGroups,
        CancellationToken ct)
    {
        var groupByDims = request.GroupBy ?? Array.Empty<string>();
        if (preparedGroups.Count == 1)
        {
            var single = preparedGroups[0];
            var result = await single.Backend.ExecuteAsync(principal, single.QueryPlan, ct).ConfigureAwait(false);
            var slottedGroups = result.Groups.Select(r => AttachSlotsToRow(r, single.Group.Units)).ToList();
            var slottedTotals = result.Totals is not null ? AttachSlotsToRow(result.Totals, single.Group.Units) : null;
            return result with { Groups = slottedGroups, Totals = slottedTotals };
        }

        // Multiple distinct filter sets: evaluate each filter group independently and merge by group key.
        var mergedByKey = new Dictionary<string, (Dictionary<string, object?> Key, Dictionary<string, object?> Aggregates, long RowCount)>(StringComparer.Ordinal);
        Dictionary<string, object?>? mergedTotalsAggs = null;
        long mergedTotalsCount = 0;

        int maxMinGroupSize = 0;
        bool anySuppressed = false;
        bool anyTruncated = false;
        int totalSuppressedGroups = 0;
        long totalSuppressedRows = 0;
        SmallGroupStrategy effectiveStrategy = request.SmallGroupStrategyOverride ?? SmallGroupStrategy.Suppress;
        MinGroupSizeSource effectiveSource = MinGroupSizeSource.Default;
        var usedBackends = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usedEnforcements = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var prepared in preparedGroups)
        {
            var fg = prepared.Group;
            var subResult = await prepared.Backend.ExecuteAsync(principal, prepared.QueryPlan, ct).ConfigureAwait(false);
            usedBackends.Add(subResult.BackendName);
            usedEnforcements.Add(subResult.EnforcementMode);

            if (subResult.Metadata.MinimumGroupSize >= maxMinGroupSize)
            {
                maxMinGroupSize = subResult.Metadata.MinimumGroupSize;
                effectiveSource = subResult.Metadata.MinimumGroupSizeSource;
                effectiveStrategy = subResult.Metadata.Strategy;
            }

            anySuppressed |= subResult.Metadata.Suppressed;
            anyTruncated |= subResult.Metadata.Truncated;
            totalSuppressedGroups += subResult.Metadata.SuppressedGroupsCount;
            totalSuppressedRows += subResult.Metadata.SuppressedRowsCount;

            foreach (var row in subResult.Groups)
            {
                var groupKeyStr = SqlEngineSemanticBackend.BuildCanonicalGroupKeyString(row.GroupKey, groupByDims, allModels, request.TimeGranularity);
                if (!mergedByKey.TryGetValue(groupKeyStr, out var existing))
                {
                    var keyCopy = new Dictionary<string, object?>(row.GroupKey, StringComparer.OrdinalIgnoreCase);
                    var aggCopy = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                    PopulateUnitSlots(row.Aggregates, fg.Units, aggCopy);
                    mergedByKey[groupKeyStr] = (keyCopy, aggCopy, row.Count);
                }
                else
                {
                    PopulateUnitSlots(row.Aggregates, fg.Units, existing.Aggregates);
                    mergedByKey[groupKeyStr] = (existing.Key, existing.Aggregates, Math.Max(existing.RowCount, row.Count));
                }
            }

            if (subResult.Totals is not null)
            {
                mergedTotalsAggs ??= new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                PopulateUnitSlots(subResult.Totals.Aggregates, fg.Units, mergedTotalsAggs);
                mergedTotalsCount = Math.Max(mergedTotalsCount, subResult.Totals.Count);
            }
        }

        var mergedGroups = mergedByKey.Values
            .Select(entry => new AggregationGroupRow(entry.Key, entry.RowCount, entry.Aggregates))
            .ToList();

        AggregationGroupRow? mergedTotals = mergedTotalsAggs is not null
            ? new AggregationGroupRow(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase), mergedTotalsCount, mergedTotalsAggs)
            : null;

        var mergedMeta = new AggregationMetadata(
            MinimumGroupSize: maxMinGroupSize,
            Strategy: effectiveStrategy,
            Suppressed: anySuppressed,
            SuppressedGroupsCount: totalSuppressedGroups,
            SuppressedRowsCount: totalSuppressedRows,
            MergedIntoOther: false,
            Truncated: anyTruncated,
            MinimumGroupSizeSource: effectiveSource);

        var reportedBackend = usedBackends.Count == 1 ? usedBackends.First() : SemanticBackendKind.SqlEngine;
        var reportedEnforcement = usedEnforcements.Count == 1
            ? usedEnforcements.First()
            : usedEnforcements.Contains(SemanticEnforcementMode.Hybrid)
                ? SemanticEnforcementMode.Hybrid
                : SemanticEnforcementMode.AutherisGateway;

        return new SemanticBackendResult(mergedGroups, mergedTotals, mergedMeta, reportedBackend, reportedEnforcement);
    }

    /// <summary>A leg that buckets by its own time dimension plans with that dimension as the default time dimension of its models.</summary>
    internal static SemanticJoinPlan ApplyLegTimeDimension(SemanticJoinPlan join, string timeDimension)
    {
        DbtSemanticModel Map(DbtSemanticModel model) => SemanticTimeGrainHelper.WithDefaultTimeDimension(model, timeDimension);

        return join with
        {
            AnchorModel = Map(join.AnchorModel),
            InvolvedModels = join.InvolvedModels.Select(Map).ToList(),
            RequiredMeasures = join.RequiredMeasures.ToDictionary(
                kv => kv.Key,
                kv => kv.Value with { Model = Map(kv.Value.Model) },
                StringComparer.OrdinalIgnoreCase)
        };
    }

    private static SemanticQueryPlan BuildSemanticQueryPlan(
        SemanticJoinPlan joinPlan,
        IReadOnlyList<DbtMetric> requestedMetrics,
        IReadOnlyDictionary<string, DbtMetric> allMetrics,
        IReadOnlyDictionary<string, TableMetadata> allResolvedTables,
        IReadOnlyList<string> groupByDims,
        string? timeGranularity,
        TableFilterClause? where,
        IReadOnlyList<TableOrderBy>? orderBy,
        int? limit,
        int? minGroupSizeOverride,
        SmallGroupStrategy? smallGroupStrategyOverride,
        IReadOnlyDictionary<string, TableAccessDecision> allTableDecisions,
        bool hasMetricScopedConsent,
        string manifestVersion,
        string? preferredBackend = null,
        IReadOnlyDictionary<string, DbtMetric>? measureToSourceMetric = null,
        IReadOnlyList<MetricViewCandidate>? metricViewCandidates = null,
        IReadOnlyList<DbtMetric>? modelCatalogMetrics = null)
    {
        var involvedNames = new HashSet<string>(joinPlan.InvolvedModels.Select(m => m.Name), StringComparer.OrdinalIgnoreCase);
        var planTables = allResolvedTables
            .Where(kv => involvedNames.Contains(kv.Key))
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        var planDecisions = allTableDecisions
            .Where(kv => involvedNames.Contains(kv.Key))
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);

        return new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: planTables,
            Joins: joinPlan.Joins,
            RequestedMetrics: requestedMetrics,
            AllMetrics: allMetrics,
            RequiredMeasures: joinPlan.RequiredMeasures,
            DimensionToModel: joinPlan.DimensionToModel,
            GroupByDimensions: groupByDims,
            TimeGranularity: timeGranularity,
            Where: where,
            OrderBy: orderBy,
            Limit: limit,
            MinGroupSizeOverride: minGroupSizeOverride,
            SmallGroupStrategyOverride: smallGroupStrategyOverride,
            TableDecisions: planDecisions,
            HasMetricScopedConsent: hasMetricScopedConsent,
            ManifestVersion: manifestVersion)
        {
            PreferredBackend = preferredBackend,
            MeasureToSourceMetric = measureToSourceMetric,
            MetricViewCandidates = metricViewCandidates,
            ModelCatalogMetrics = modelCatalogMetrics
        };
    }

    private static TableFilterClause? CombineRawFiltersWithWhere(
        IReadOnlyList<string> rawFilters,
        TableFilterClause? requestWhere,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        bool preserveEntityPrefixForCrossModel)
    {
        var anchorTable = resolvedTables[anchorModel.Name];
        if (rawFilters.Count == 0)
        {
            return CombineMetricFiltersWithWhere([], requestWhere, anchorTable);
        }

        // Translate dbt filter templates (resolving dimension/entity expr and cross-model prefixes) before combining with requestWhere.
        var cleanedMetrics = new List<DbtMetric>(rawFilters.Count);
        foreach (var raw in rawFilters)
        {
            var cleaned = SemanticDbtFilterTemplate.CleanAndResolve(
                raw,
                anchorModel,
                allModels,
                preserveEntityPrefixForCrossModel: preserveEntityPrefixForCrossModel);
            cleanedMetrics.Add(new DbtMetric(
                Name: "__filter",
                Type: "simple",
                Description: null,
                Label: null,
                Filter: cleaned.CleanedSql,
                TypeParams: null,
                Dimensions: [],
                Measures: [],
                Meta: new Dictionary<string, string>()));
        }

        return CombineMetricFiltersWithWhere(cleanedMetrics, requestWhere, anchorTable);
    }

    private static AggregationGroupRow AttachSlotsToRow(AggregationGroupRow row, IReadOnlyList<SemanticAtomicMetricUnit> units)
    {
        var copy = new Dictionary<string, object?>(row.Aggregates, StringComparer.OrdinalIgnoreCase);
        PopulateUnitSlots(row.Aggregates, units, copy);
        return row with { Aggregates = copy };
    }

    private static void PopulateUnitSlots(
        IReadOnlyDictionary<string, object?> sourceAggs,
        IReadOnlyList<SemanticAtomicMetricUnit> units,
        Dictionary<string, object?> targetAggs)
    {
        foreach (var unit in units)
        {
            if (sourceAggs.TryGetValue(unit.MeasureAlias, out var val) ||
                (unit.SourceMetric is not null && sourceAggs.TryGetValue(unit.SourceMetric.Name, out val)))
            {
                targetAggs[unit.SlotKey] = val;
            }
        }
    }

    private static IReadOnlyList<AggregationGroupRow> StripInternalSlots(IReadOnlyList<AggregationGroupRow> rows) =>
        rows.Select(StripInternalSlotsFromRow).ToList();

    private static AggregationGroupRow StripInternalSlotsFromRow(AggregationGroupRow row)
    {
        bool anyInternal = row.Aggregates.Keys.Any(IsInternalSlotKey);
        if (!anyInternal)
        {
            return row;
        }

        var cleaned = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in row.Aggregates)
        {
            if (!IsInternalSlotKey(k))
            {
                cleaned[k] = v;
            }
        }

        return row with { Aggregates = cleaned };
    }

    private static bool IsInternalSlotKey(string key) =>
        key.StartsWith("__slot_", StringComparison.Ordinal) ||
        key.StartsWith("__eval_", StringComparison.Ordinal);

    private static (IReadOnlyList<AggregationGroupRow> Rows, bool LimitTruncated) ApplyPostMergeOrderAndLimit(
        IReadOnlyList<AggregationGroupRow> rows,
        IReadOnlyList<TableOrderBy>? orderBy,
        int? limit) =>
        SemanticPostProcessor.ApplyOrderAndLimit(rows, orderBy, limit);
}
