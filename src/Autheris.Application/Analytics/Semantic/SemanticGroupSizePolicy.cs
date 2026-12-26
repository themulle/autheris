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
        AnalyticsOptions analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider,
        ILogger? logger,
        CancellationToken ct) =>
        ResolveAsync(plan, analyticsOptions, protectionProvider, logger, additionalMetricView: null, ct);

    public static async Task<EffectiveMinGroupSize> ResolveAsync(
        SemanticQueryPlan plan,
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
            int defaultFloor = Math.Max(1, analyticsOptions.Privacy.DefaultMinGroupSize);
            if (plan.MinGroupSizeOverride is > 0 && plan.MinGroupSizeOverride.Value > defaultFloor)
            {
                return new EffectiveMinGroupSize(plan.MinGroupSizeOverride.Value, MinGroupSizeSource.Request);
            }

            return new EffectiveMinGroupSize(defaultFloor, MinGroupSizeSource.Default);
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
                    .LoadProtectionFailClosedAsync(protectionProvider, table.Identifier, ct)
                    .ConfigureAwait(false);
            }
        }

        var operatorFloor = GovernedAggregationService.BuildOperatorFloor(analyticsOptions, hasExplicitOptions: true, tables);
        var query = new AggregationQuery(tables[0].Identifier, MinGroupSizeOverride: plan.MinGroupSizeOverride);
        var resolved = GovernedAggregationService.Resolve(tables, query, operatorFloor, analyticsOptions.Privacy, logger, protections);

        // Minimum group size protects aggregate-only callers and personal data.
        // When a caller holds PDP-verified row-level read access on every involved backing table (excluding inherently
        // aggregate-only metric views) and neither the tables nor an acceleration metric view carry personal data
        // or a stricter catalog threshold, only the implicit default floor is lowered to 1; explicit operator floors,
        // catalog raises, and metric/measure overrides are preserved.
        bool viewAllowsRowReadEquivalence = additionalMetricView is null ||
            (additionalMetricView.NonPersonal == true &&
             !ClassificationMetadata.IsTableSensitive(additionalMetricView) &&
             (additionalMetricView.EffectiveMinGroupSize is null or <= 1));

        if (viewAllowsRowReadEquivalence &&
            CallerHasRowReadOnAllTables(plan) &&
            !InvolvesPersonalData(tables, protections) &&
            !operatorFloor.IsExplicit &&
            resolved.Source == MinGroupSizeSource.Default)
        {
            if (plan.MinGroupSizeOverride is > 1)
            {
                return new EffectiveMinGroupSize(plan.MinGroupSizeOverride.Value, MinGroupSizeSource.Request);
            }

            return new EffectiveMinGroupSize(1, MinGroupSizeSource.Default);
        }

        return resolved;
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
            ValidateDimensionReferenceClear(plan, modelsByName, dim, isFilter: false);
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
                ValidateDimensionReferenceClear(plan, modelsByName, rawCol, isFilter: true);
            }
        }
    }

    /// <summary>
    /// The extreme-function rule of the single-table aggregation for semantic plans: with a minimum group size above 1, MIN, MAX and
    /// COUNT_DISTINCT of a column that is not a group column are refused, because per group they publish one individual's value.
    /// </summary>
    public static void EnforceExtremeAggregateRule(
        SemanticQueryPlan plan,
        int minGroupSize,
        SmallGroupStrategy strategy,
        Func<DbtMeasure, AggregateFunction, TableMetadata, string?> resolveMeasureColumn,
        Func<string?, AggregateFunction> parseAggregateFunction)
    {
        if (!SmallGroupRule.RefusesExtremes(minGroupSize, strategy))
        {
            return;
        }

        // Only a column whose exact value every group shows; a grain can come from the name, the request or the model.
        var published = GroupedDimensions(plan).Where(static d => !d.HidesValue).Select(static d => (d.Owner.Name, d.Physical)).ToList();
        foreach (var rm in plan.RequiredMeasures.Values)
        {
            var function = parseAggregateFunction(rm.Measure.Aggregation);
            if (!SmallGroupRule.IsRestrictedExtreme(function))
            {
                continue;
            }

            var column = plan.ResolvedTables.TryGetValue(rm.Model.Name, out var table) ? resolveMeasureColumn(rm.Measure, function, table) : null;
            if (column is not null && !published.Exists(p => string.Equals(p.Name, rm.Model.Name, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(p.Physical.Trim(), column, StringComparison.OrdinalIgnoreCase)))
            {
                throw new ArgumentException(
                    $"Aggregate function '{function}' on non-group column '{column}' is not permitted when minimum group size is greater than 1.",
                    nameof(plan));
            }
        }
    }

    /// <summary>
    /// Splits the groups of a semantic result at the minimum group size and applies the complementary suppression of the single-table
    /// aggregation, so a suppressed group cannot be recovered by subtracting the surviving groups from a total.
    /// </summary>
    public static (List<T> Kept, List<T> Suppressed) SplitSmallGroups<T>(
        IReadOnlyList<T> groups,
        Func<T, bool> isSmall,
        Func<T, long> count,
        Func<T, IReadOnlyDictionary<string, object?>> key,
        bool grouped)
    {
        var kept = new List<T>(groups.Count);
        var suppressed = new List<T>();
        foreach (var group in groups)
        {
            (isSmall(group) ? suppressed : kept).Add(group);
        }

        if (grouped)
        {
            SmallGroupRule.ApplyComplementarySuppression(kept, suppressed, count, key);
        }

        return (kept, suppressed);
    }

    private static void ValidateDimensionReferenceClear(
        SemanticQueryPlan plan,
        IReadOnlyDictionary<string, DbtSemanticModel> modelsByName,
        string rawCol,
        bool isFilter)
    {
        var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(rawCol);
        DbtSemanticModel? ownerModel = null;
        string physExpr;

        if (SemanticTimeGrainHelper.TryParseDimensionRef(rawCol, plan.InvolvedModels, out var timeRef) && timeRef is not null)
        {
            var ownerName = timeRef.IsMetricTime
                ? plan.AnchorModel.Name
                : plan.DimensionToModel.TryGetValue(rawCol, out var qm) && modelsByName.ContainsKey(qm)
                    ? qm
                    : plan.DimensionToModel.TryGetValue(timeRef.BaseDimensionName, out var bm) && modelsByName.ContainsKey(bm)
                        ? bm
                        : plan.AnchorModel.Name;
            ownerModel = modelsByName.TryGetValue(ownerName, out var mdl) ? mdl : plan.AnchorModel;
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel)
                : ownerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            physExpr = timeDim?.ColumnExpr ?? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, timeRef.BaseDimensionName);
            leaf = timeRef.BaseDimensionName;
        }
        else
        {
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
                ownerModel = isFilter ? FindModelOwningColumn(plan, leaf) : plan.AnchorModel;
            }

            if (ownerModel is null)
            {
                return;
            }

            physExpr = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);
        }

        if (!plan.ResolvedTables.TryGetValue(ownerModel.Name, out var tbl) ||
            !plan.TableDecisions.TryGetValue(ownerModel.Name, out var dec))
        {
            return;
        }

        if (tbl.HasColumn(physExpr))
        {
            EnsureColumnClear(dec, tbl, physExpr, isFilter);
            return;
        }

        var physicalCols = SemanticSqlColumnQualifier.IsPlainIdentifier(physExpr)
            ? [physExpr.Trim()]
            : SemanticSqlColumnQualifier.ExtractColumnIdentifiers(physExpr);
        bool checkedAny = false;
        foreach (var col in physicalCols)
        {
            if (tbl.HasColumn(col))
            {
                EnsureColumnClear(dec, tbl, col, isFilter);
                checkedAny = true;
            }
        }

        if (!checkedAny && tbl.HasColumn(leaf))
        {
            EnsureColumnClear(dec, tbl, leaf, isFilter);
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
            if (table.NonPersonal != true)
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

    /// <summary>
    /// Enforces the <c>RestrictNegatedFilters</c> guard across joined/expression semantic paths using the union of
    /// involved table metadata and resolved grouped columns.
    /// </summary>
    public static void EnforceNegatedFilterGuard(
        SemanticQueryPlan plan,
        int effectiveMinGroupSize,
        bool restrictNegatedFilters)
    {
        if (effectiveMinGroupSize <= 1 ||
            !restrictNegatedFilters ||
            plan.Where is null ||
            string.IsNullOrWhiteSpace(plan.Where.SqlPredicate) ||
            plan.ResolvedTables.Count == 0)
        {
            return;
        }

        var combinedColumns = new List<TableColumn>();
        var seenColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var primaryKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var uniqueIndexes = new List<TableIndexDefinition>();

        foreach (var table in plan.ResolvedTables.Values)
        {
            foreach (var col in table.Columns)
            {
                if (seenColumns.Add(col.ColumnName))
                {
                    combinedColumns.Add(col);
                }
            }

            foreach (var pk in table.PrimaryKeyColumns)
            {
                primaryKeys.Add(pk);
            }

            foreach (var idx in table.Indexes)
            {
                if (idx.IsUnique)
                {
                    uniqueIndexes.Add(idx);
                }
            }
        }

        // Include logical dimension/entity names that alias physical isolating columns or SQL keywords.
        var tableIsolatingCols = new HashSet<string>(primaryKeys, StringComparer.OrdinalIgnoreCase);
        foreach (var idx in uniqueIndexes)
        {
            foreach (var col in idx.Columns)
            {
                tableIsolatingCols.Add(col);
            }
        }

        foreach (var model in plan.InvolvedModels)
        {
            if (!plan.ResolvedTables.TryGetValue(model.Name, out var modelTable))
            {
                continue;
            }

            var modelUniqueCols = new HashSet<string>(modelTable.PrimaryKeyColumns, StringComparer.OrdinalIgnoreCase);
            foreach (var idx in modelTable.Indexes.Where(i => i.IsUnique))
            {
                foreach (var c in idx.Columns)
                {
                    modelUniqueCols.Add(c);
                }
            }

            foreach (var dim in model.Dimensions)
            {
                if (seenColumns.Add(dim.Name))
                {
                    combinedColumns.Add(new TableColumn { ColumnName = dim.Name, DataType = "varchar" });
                }

                if (modelUniqueCols.Contains(dim.ColumnExpr))
                {
                    primaryKeys.Add(dim.Name);
                }
            }

            foreach (var ent in model.Entities)
            {
                if (seenColumns.Add(ent.Name))
                {
                    combinedColumns.Add(new TableColumn { ColumnName = ent.Name, DataType = "varchar" });
                }

                if (modelUniqueCols.Contains(ent.ColumnExpr))
                {
                    primaryKeys.Add(ent.Name);
                }
            }
        }

        var anchorTable = plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var anchor)
            ? anchor
            : plan.ResolvedTables.Values.First();

        var combinedMetadata = anchorTable with
        {
            Columns = combinedColumns,
            PrimaryKeyColumns = primaryKeys.ToList(),
            Indexes = uniqueIndexes
        };

        var groupedColumns = CollectGroupedColumnsForNegationGuard(plan);
        if (AggregationNegationGuard.RejectsPredicate(plan.Where.SqlPredicate, groupedColumns, combinedMetadata, knownColumnsOnly: false))
        {
            throw new AggregationFilterRejectedException();
        }
    }

    private static HashSet<string> CollectGroupedColumnsForNegationGuard(SemanticQueryPlan plan)
    {
        var grouped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dim in GroupedDimensions(plan))
        {
            if (dim.HidesValue)
            {
                // The name of the bucket is published, the name of the column is not.
                if (dim.TimeRef?.Grain is not null)
                {
                    grouped.Add(dim.Name);
                    grouped.Add(dim.Leaf);
                }

                continue;
            }

            grouped.Add(dim.Name);
            grouped.Add(dim.Leaf);
            grouped.Add(dim.Physical);
            if (dim.TimeRef is { } timeRef)
            {
                grouped.Add(timeRef.BaseDimensionName);
                grouped.Add(timeRef.QualifiedBaseName);
                if (dim.TimeDimensionName is { } timeName)
                {
                    grouped.Add(timeName);
                }
            }
        }

        return grouped;
    }

    /// <param name="HidesValue">The groups show a time bucket that is coarser than the values of the column.</param>
    private sealed record GroupedDimension(
        string Name, string Leaf, DbtSemanticModel Owner, string Physical, SemanticTimeDimensionRef? TimeRef, string? TimeDimensionName, bool HidesValue);

    /// <summary>The dimensions a plan groups by with the column each of them reads; the one place that decides whether a grain hides its value.</summary>
    private static IEnumerable<GroupedDimension> GroupedDimensions(SemanticQueryPlan plan)
    {
        var modelsByName = plan.InvolvedModels.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        DbtSemanticModel OwnerOf(string name, string fallback) =>
            plan.DimensionToModel.TryGetValue(name, out var qualified) && modelsByName.TryGetValue(qualified, out var byName) ? byName
            : plan.DimensionToModel.TryGetValue(fallback, out var plain) && modelsByName.TryGetValue(plain, out var byFallback) ? byFallback
            : plan.AnchorModel;

        foreach (var dim in plan.GroupByDimensions)
        {
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            if (!SemanticTimeGrainHelper.TryParseDimensionRef(dim, plan.InvolvedModels, out var timeRef) || timeRef is null)
            {
                var dimOwner = OwnerOf(dim, leaf);
                yield return new GroupedDimension(dim, leaf, dimOwner, SqlEngineSemanticBackend.ResolveDimensionColumnExpr(dimOwner, leaf), null, null, HidesValue: false);
                continue;
            }

            var owner = timeRef.IsMetricTime ? plan.AnchorModel : OwnerOf(dim, timeRef.BaseDimensionName);
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(owner)
                : owner.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            var physical = timeDim?.ColumnExpr ?? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(owner, timeRef.BaseDimensionName);
            var grain = timeRef.Grain ?? timeDim?.TimeGranularity ?? plan.TimeGranularity;
            var hides = !string.IsNullOrWhiteSpace(grain) && SemanticTimeGrainHelper.IsStandardGranularity(grain)
                && SmallGroupRule.HidesValue(SemanticTimeGrainHelper.ToTimeBucketInterval(grain), plan.ResolvedTables.GetValueOrDefault(owner.Name)?.GetColumn(physical)?.DataType);
            yield return new GroupedDimension(dim, leaf, owner, physical, timeRef, timeDim?.Name, hides);
        }
    }
}
