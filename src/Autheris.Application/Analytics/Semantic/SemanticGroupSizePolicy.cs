namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>
/// Shared minimum group size, small-group strategy, and planned table decision helpers across all semantic execution paths
/// (single model, star-schema joins, multi-fact merges, and Databricks metric views).
/// </summary>
internal static class SemanticGroupSizePolicy
{
    public static Task<EffectiveMinGroupSize> ResolveAsync(
        SemanticQueryPlan plan,
        TenantId tenantId,
        AnalyticsOptions analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider,
        ILogger? logger,
        CancellationToken ct) =>
        ResolveAsync(plan, tenantId, analyticsOptions, protectionProvider, logger, additionalMetricView: null, ct);

    public static async Task<EffectiveMinGroupSize> ResolveAsync(
        SemanticQueryPlan plan,
        TenantId tenantId,
        AnalyticsOptions analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider,
        ILogger? logger,
        TableMetadata? additionalMetricView,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(analyticsOptions);

        if (plan.ResolvedMinGroupSize is { } preResolved)
        {
            return preResolved;
        }

        if (plan.ResolvedTables.Count == 0 && additionalMetricView is null)
        {
            return new EffectiveMinGroupSize(Math.Max(1, analyticsOptions.Privacy.DefaultMinGroupSize), MinGroupSizeSource.Default);
        }

        var tables = plan.ResolvedTables.Values.ToList();
        if (additionalMetricView is not null && tables.All(t => t.Identifier != additionalMetricView.Identifier))
        {
            tables.Add(additionalMetricView);
        }

        Dictionary<TableIdentifier, EffectiveProtection>? protections = null;
        if (protectionProvider is not null)
        {
            protections = new Dictionary<TableIdentifier, EffectiveProtection>();
            foreach (var table in tables)
            {
                protections[table.Identifier] = await GovernedAggregationService
                    .LoadProtectionFailClosedAsync(protectionProvider, tenantId, table.Identifier, ct)
                    .ConfigureAwait(false);
            }
        }

        // Minimum group size protects aggregate-only callers and personal data.
        // When a caller holds PDP-verified row-level read access on every involved backing table (excluding inherently
        // aggregate-only metric views) and neither the tables nor an acceleration metric view carry personal data
        // or a stricter catalog threshold, groups are not suppressed so semantic results match table/WebSQL queries.
        bool viewAllowsRowReadEquivalence = additionalMetricView is null ||
            (additionalMetricView.EffectiveNonPersonal &&
             !ClassificationMetadata.IsTableSensitive(additionalMetricView) &&
             (additionalMetricView.EffectiveMinGroupSize is null or <= 1));

        if (viewAllowsRowReadEquivalence && CallerHasRowReadOnAllTables(plan) && !InvolvesPersonalData(tables, protections))
        {
            return new EffectiveMinGroupSize(1, MinGroupSizeSource.Default);
        }

        var floor = GovernedAggregationService.BuildOperatorFloor(analyticsOptions, hasExplicitOptions: true, tables);
        var query = new AggregationQuery(tables[0].Identifier, MinGroupSizeOverride: plan.MinGroupSizeOverride);
        return GovernedAggregationService.Resolve(tables, query, floor, analyticsOptions.Privacy, logger, protections);
    }

    public static SmallGroupStrategy ResolveEffectiveStrategy(AnalyticsOptions options, SemanticQueryPlan plan) =>
        GovernedAggregationService.ResolveEffectiveSmallGroupStrategy(
            options,
            plan.SmallGroupStrategyOverride,
            plan.ResolvedTables.Values.ToList());

    public static IReadOnlyDictionary<TableIdentifier, TableAccessDecision>? BuildPlannedTableDecisions(
        SemanticQueryPlan plan,
        TableMetadata? additionalTable = null,
        TableAccessDecision? additionalDecision = null)
    {
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>();
        foreach (var model in plan.InvolvedModels)
        {
            if (plan.ResolvedTables.TryGetValue(model.Name, out var table) &&
                plan.TableDecisions.TryGetValue(model.Name, out var decision) &&
                decision is { EvaluatedByPdp: true, EvaluatedAsProductDefiner: false } &&
                decision.Table == table.Identifier)
            {
                decisions[table.Identifier] = decision;
            }
        }

        if (additionalTable is not null &&
            additionalDecision is { EvaluatedByPdp: true, EvaluatedAsProductDefiner: false } &&
            additionalDecision.Table == additionalTable.Identifier)
        {
            decisions[additionalTable.Identifier] = additionalDecision;
        }

        return decisions.Count > 0 ? decisions : null;
    }

    public static void ValidatePlanColumns(
        SemanticQueryPlan plan,
        Func<DbtMeasure, AggregateFunction, TableMetadata, string?> resolveMeasureColumn,
        Func<string?, AggregateFunction> parseAggregateFunction)
    {
        if (plan.TableDecisions.Count == 0)
        {
            return;
        }

        var modelsByName = plan.InvolvedModels.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);

        foreach (var dim in plan.GroupByDimensions)
        {
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            var ownerName = plan.DimensionToModel.TryGetValue(dim, out var qm) ? qm
                : plan.DimensionToModel.TryGetValue(leaf, out var lm) ? lm
                : plan.AnchorModel.Name;
            var ownerModel = modelsByName.TryGetValue(ownerName, out var mdl) ? mdl : plan.AnchorModel;
            var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);
            if (plan.ResolvedTables.TryGetValue(ownerModel.Name, out var tbl) &&
                plan.TableDecisions.TryGetValue(ownerModel.Name, out var dec) &&
                tbl.HasColumn(physCol))
            {
                EnsureColumnClear(dec, tbl, physCol, isFilter: false);
            }
        }

        foreach (var rm in plan.RequiredMeasures.Values)
        {
            if (!plan.ResolvedTables.TryGetValue(rm.Model.Name, out var tbl) ||
                !plan.TableDecisions.TryGetValue(rm.Model.Name, out var dec))
            {
                continue;
            }

            var aggFunc = parseAggregateFunction(rm.Measure.Aggregation);
            var targetCol = resolveMeasureColumn(rm.Measure, aggFunc, tbl);
            if (!string.IsNullOrWhiteSpace(targetCol) && tbl.HasColumn(targetCol))
            {
                EnsureColumnClear(dec, tbl, targetCol, isFilter: false);
            }
        }

        if (plan.Where?.ReferencedColumns is { Count: > 0 } whereCols)
        {
            foreach (var rawCol in whereCols)
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(rawCol);
                DbtSemanticModel? ownerModel = null;
                if (plan.DimensionToModel.TryGetValue(rawCol, out var qm) && modelsByName.TryGetValue(qm, out var qMdl))
                {
                    ownerModel = qMdl;
                }
                else if (plan.DimensionToModel.TryGetValue(leaf, out var lm) && modelsByName.TryGetValue(lm, out var lMdl))
                {
                    ownerModel = lMdl;
                }
                else
                {
                    ownerModel = FindModelOwningColumn(plan, leaf);
                }

                if (ownerModel is null)
                {
                    continue;
                }

                var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);
                if (plan.ResolvedTables.TryGetValue(ownerModel.Name, out var tbl) &&
                    plan.TableDecisions.TryGetValue(ownerModel.Name, out var dec))
                {
                    var colToCheck = tbl.HasColumn(physCol) ? physCol : (tbl.HasColumn(leaf) ? leaf : null);
                    if (colToCheck is not null)
                    {
                        EnsureColumnClear(dec, tbl, colToCheck, isFilter: true);
                    }
                }
            }
        }
    }

    private static DbtSemanticModel? FindModelOwningColumn(SemanticQueryPlan plan, string leaf)
    {
        if (plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var anchorTable) &&
            (anchorTable.HasColumn(leaf) ||
             anchorTable.HasColumn(SqlEngineSemanticBackend.ResolveDimensionColumnExpr(plan.AnchorModel, leaf))))
        {
            return plan.AnchorModel;
        }

        foreach (var model in plan.InvolvedModels)
        {
            if (plan.ResolvedTables.TryGetValue(model.Name, out var tbl) &&
                (tbl.HasColumn(leaf) ||
                 tbl.HasColumn(SqlEngineSemanticBackend.ResolveDimensionColumnExpr(model, leaf))))
            {
                return model;
            }
        }

        return null;
    }

    private static void EnsureColumnClear(TableAccessDecision decision, TableMetadata table, string columnName, bool isFilter)
    {
        var access = decision.GetEffectiveColumnAccess(columnName, table);
        if (access == ColumnAccessLevel.Mask)
        {
            throw isFilter
                ? new MaskedAggregationException(columnName, $"Filtering on masked column '{columnName}' in an aggregation query is forbidden.")
                : new MaskedAggregationException(columnName);
        }

        if (access != ColumnAccessLevel.Clear)
        {
            throw new AggregationColumnUnavailableException();
        }
    }

    private static bool CallerHasRowReadOnAllTables(SemanticQueryPlan plan)
    {
        if (plan.HasMetricScopedConsent || plan.InvolvedModels.Count == 0 || plan.ResolvedTables.Count == 0)
        {
            return false;
        }

        foreach (var model in plan.InvolvedModels)
        {
            if (!plan.ResolvedTables.TryGetValue(model.Name, out var table) ||
                table.Table.ObjectKind == DiscoveryObjectKind.MetricView ||
                !plan.TableDecisions.TryGetValue(model.Name, out var decision) ||
                !decision.IsAllowed ||
                !decision.EvaluatedByPdp ||
                decision.EvaluatedAsProductDefiner)
            {
                return false;
            }
        }

        return true;
    }

    private static bool InvolvesPersonalData(
        IEnumerable<TableMetadata> tables,
        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? protections)
    {
        foreach (var table in tables)
        {
            if (table.NonPersonal == false)
            {
                return true;
            }

            if (ClassificationMetadata.IsTableSensitive(table))
            {
                return true;
            }

            if (protections is not null && protections.TryGetValue(table.Identifier, out var protection))
            {
                if (!string.IsNullOrWhiteSpace(protection.TableMaskCategory))
                {
                    return true;
                }

                foreach (var colProtection in protection.Columns.Values)
                {
                    if (!string.IsNullOrWhiteSpace(colProtection.EffectiveMaskCategory))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }
}
