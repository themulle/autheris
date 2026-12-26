namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class SemanticMetricQueryService
{
    /// <summary>
    /// The answer of a plan-only request (<see cref="MetricQueryRequest.PlanOnly"/>). Every prepared filter group is validated as its backend
    /// validates it before the read (column access and masking of the group-by, measure and filter columns, then the rule for extreme values and the
    /// negated-filter guard at the effective minimum group size); a refusal is the same exception the execution throws. No backend, result cache or time spine is
    /// contacted, no success audit is written (nothing was read) and the result carries no groups.
    /// </summary>
    private async Task<MetricQueryResult> BuildPlanOnlyResultAsync(
        MetricQueryRequest request,
        IReadOnlyDictionary<string, DbtMetric> resolvedMetrics,
        string catalogVersion,
        IReadOnlyList<DbtSemanticModel> allInvolvedModels,
        SemanticJoinPlan primaryJoinPlan,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        TableMetadata tableMetadata,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<PreparedFilterGroup> preparedGroups,
        CancellationToken ct)
    {
        EffectiveMinGroupSize? strictest = null;
        foreach (var prepared in preparedGroups)
        {
            var plan = prepared.QueryPlan;
            var onMetricView = prepared.Backend is DatabricksMetricViewSemanticBackend;
            if (onMetricView)
            {
                DatabricksMetricViewSemanticBackend.ValidatePlanColumnsWithoutReading(plan);
            }
            else
            {
                SqlEngineSemanticBackend.ValidatePlanColumnsWithoutReading(plan);
            }

            var minGroup = await SemanticGroupSizePolicy
                .ResolveAsync(plan, _analyticsOptions, _protectionProvider, _logger, ct)
                .ConfigureAwait(false);
            var strategy = SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan);
            if (onMetricView)
            {
                DatabricksMetricViewSemanticBackend.EnforceExtremeAggregateRule(plan, minGroup.Value, strategy);
            }
            else
            {
                SqlEngineSemanticBackend.EnforceExtremeAggregateRule(plan, minGroup.Value, strategy);
            }

            SemanticGroupSizePolicy.EnforceNegatedFilterGuard(plan, minGroup.Value, _analyticsOptions.Privacy.RestrictNegatedFilters);
            if (strictest is null || minGroup.Value > strictest.Value.Value)
            {
                strictest = minGroup;
            }
        }

        var backends = preparedGroups.Select(static p => p.Backend).DistinctBy(static b => b.BackendName, StringComparer.OrdinalIgnoreCase).ToList();
        var backendName = backends.Count == 1 ? backends[0].BackendName : SemanticBackendKind.SqlEngine;
        var enforcement = backends.Count == 1 ? backends[0].EnforcementMode : SemanticEnforcementMode.AutherisGateway;

        var metadata = new AggregationMetadata(
            MinimumGroupSize: strictest?.Value ?? Math.Max(1, _analyticsOptions.Privacy.DefaultMinGroupSize),
            Strategy: request.SmallGroupStrategyOverride ?? SmallGroupStrategy.Suppress,
            Suppressed: false,
            SuppressedGroupsCount: 0,
            SuppressedRowsCount: 0,
            MergedIntoOther: false,
            Truncated: false,
            MinimumGroupSizeSource: strictest?.Source ?? MinGroupSizeSource.Default);

        string manifestVersion = resolvedMetrics.Values
            .Select(m => m.Version)
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))
            ?? catalogVersion
            ?? "1.0";

        var aggregateSelections = BuildValueKindSelections(evalPlan.AllRequiredMeasures, resolvedMetrics.Values, resolvedTables);
        var datasetFacts = allInvolvedModels
            .Select(model => DatasetAccessFacts.From(
                SemanticVirtualTables.IdentifierFor(model.Name),
                [],
                tableDecisions[model.Name]))
            .ToList();

        return new MetricQueryResult(
            Metrics: resolvedMetrics.Keys.ToList(),
            ManifestVersion: manifestVersion,
            Groups: [],
            Totals: null,
            Metadata: metadata,
            MetricDefinitions: resolvedMetrics.ToDictionary(kv => kv.Key, kv => MetricDefinitionSummary.From(kv.Value), StringComparer.OrdinalIgnoreCase))
        {
            MetricValueKinds = ComputeMetricValueKinds(resolvedMetrics.Values, aggregateSelections, tableMetadata),
            DimensionValueKinds = ComputeDimensionValueKinds(request.GroupBy, primaryJoinPlan, resolvedTables),
            Backend = backendName,
            Enforcement = enforcement,
            DatasetFacts = datasetFacts
        };
    }
}
