namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Security;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

internal sealed record MetricViewDimensionBinding(
    string RequestedDimension,
    string ViewColumnName,
    string? EffectiveTimeGrain,
    bool AlreadyAtRequestedGrain);

internal sealed record MetricViewQueryMapping(
    TableMetadata Table,
    TableAccessDecision? Decision,
    IReadOnlyDictionary<string, string> MeasureToViewColumn,
    IReadOnlyList<MetricViewDimensionBinding> Dimensions,
    string? RewrittenWhereSql,
    bool CallerHasRowReadEquivalent,
    bool IsDirectBackingView);

/// <summary>
/// Per-query routing, coverage, and column-mapping planner for Databricks metric views (<see cref="DiscoveryObjectKind.MetricView"/>).
/// Verifies consistency with the semantic manifest and confirms complete coverage of requested metrics, flattened/joined
/// dimensions, query/metric filters, and governance constraints before allowing pushdown.
/// </summary>
internal static class MetricViewRoutingPlanner
{
    public static bool TrySelectCandidate(
        SemanticQueryPlan plan,
        int defaultMinGroupSize,
        out MetricViewQueryMapping? mapping)
    {
        ArgumentNullException.ThrowIfNull(plan);

        // If an explicit backend other than DatabricksMetricView was requested, never route to a metric view
        // unless the anchor model's own backing table IS a metric view (SQL engine cannot execute MEASURE()).
        bool anchorIsDirectMetricView =
            plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var anchorTable) &&
            anchorTable.Table.ObjectKind == DiscoveryObjectKind.MetricView;

        if (string.Equals(plan.PreferredBackend, SemanticBackendKind.SqlEngine, StringComparison.OrdinalIgnoreCase) &&
            !anchorIsDirectMetricView)
        {
            mapping = null;
            return false;
        }

        if (plan.MetricViewCandidates is { Count: > 0 } candidates)
        {
            foreach (var candidate in candidates)
            {
                if (!candidate.IsConsistent)
                {
                    continue;
                }

                bool candidateIsDirect =
                    plan.Joins.Count == 0 &&
                    anchorIsDirectMetricView &&
                    anchorTable is not null &&
                    candidate.Table.Identifier == anchorTable.Identifier;

                if (TryPlanSingleCandidate(
                        plan,
                        candidate.Table,
                        candidate.Decision,
                        candidate.CallerHasRowReadEquivalent,
                        defaultMinGroupSize,
                        out mapping,
                        isDirectBackingView: candidateIsDirect))
                {
                    return true;
                }
            }
        }

        // Direct backing MetricView table (single-model query where the model itself points to a MetricView).
        if (plan.Joins.Count == 0 && anchorIsDirectMetricView && anchorTable is not null)
        {
            var decision = plan.TableDecisions.GetValueOrDefault(plan.AnchorModel.Name);
            return TryPlanSingleCandidate(
                plan,
                anchorTable,
                decision,
                callerHasRowReadEquivalent: false,
                defaultMinGroupSize,
                out mapping,
                isDirectBackingView: true);
        }

        mapping = null;
        return false;
    }

    public static bool TryPlanSingleCandidate(
        SemanticQueryPlan plan,
        TableMetadata mvTable,
        TableAccessDecision? mvDecision,
        bool callerHasRowReadEquivalent,
        int defaultMinGroupSize,
        out MetricViewQueryMapping? mapping,
        bool isDirectBackingView = false)
    {
        mapping = null;
        if (!mvTable.Table.IsActive || mvTable.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return false;
        }

        if (mvDecision is not null && !mvDecision.IsAllowed)
        {
            return false;
        }

        // Re-verify live consistency with the semantic manifest (fail closed on any divergence).
        var relevantMetrics = CollectRelevantMetrics(plan);
        var consistencyMetrics = plan.ModelCatalogMetrics ?? relevantMetrics;
        if (!MetricViewConsistencyChecker.ValidateConsistency(
                plan.AnchorModel,
                plan.InvolvedModels,
                consistencyMetrics,
                mvTable,
                out _))
        {
            return false;
        }

        // Multi-fact queries spanning distinct fact models fall back to multi-fact merge so each fact leg is planned cleanly.
        var distinctMeasureModels = plan.RequiredMeasures.Values
            .Select(rm => rm.Model.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (distinctMeasureModels.Count > 1)
        {
            return false;
        }

        // 1. Map every required measure / simple metric to an exposed, clear-access Measure column on mvTable.
        var measureToViewColumn = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            DbtMetric? sourceMetric = null;
            if (plan.MeasureToSourceMetric is not null &&
                plan.MeasureToSourceMetric.TryGetValue(measureName, out var mappedMetric))
            {
                sourceMetric = mappedMetric;
            }
            else
            {
                sourceMetric = plan.RequestedMetrics.FirstOrDefault(m =>
                    string.Equals(m.Name, measureName, StringComparison.OrdinalIgnoreCase) ||
                    m.Measures.Contains(measureName, StringComparer.OrdinalIgnoreCase));
            }

            var measureCol = MetricViewConsistencyChecker.FindMeasureColumn(
                mvTable,
                sourceMetric,
                rm.Measure.Name,
                rm.Measure.Expr);
            if (measureCol is null || measureCol.DiscoveryHidden || measureCol.Role != MetricViewColumnRole.Measure)
            {
                return false;
            }

            if (mvDecision is not null &&
                mvDecision.GetEffectiveColumnAccess(measureCol.ColumnName, mvTable) != ColumnAccessLevel.Clear)
            {
                return false;
            }

            measureToViewColumn[measureName] = measureCol.ColumnName;
        }

        // 2. Verify static view filter (if declared on the metric view) matches the active metric filter.
        var viewFilter = MetricViewConsistencyChecker.ReadViewDeclaredFilter(mvTable);
        if (!string.IsNullOrWhiteSpace(viewFilter))
        {
            var activeMetricFilters = relevantMetrics
                .Select(m => m.Filter)
                .Where(f => !string.IsNullOrWhiteSpace(f))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (activeMetricFilters.Count != 1 ||
                !MetricViewConsistencyChecker.FiltersEquivalent(viewFilter, activeMetricFilters[0], plan.AnchorModel, plan.InvolvedModels))
            {
                return false;
            }
        }

        // 3. Map every GroupBy dimension (including flattened star-schema joined dimensions and time grains).
        var dimBindings = new List<MetricViewDimensionBinding>(plan.GroupByDimensions.Count);
        var viewGrain = MetricViewConsistencyChecker.ReadViewDeclaredGrain(mvTable);
        var modelsByName = plan.InvolvedModels.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);

        foreach (var dim in plan.GroupByDimensions)
        {
            if (!TryResolveDimensionColumn(
                    dim,
                    plan,
                    modelsByName,
                    mvTable,
                    mvDecision,
                    viewGrain,
                    out var binding) || binding is null)
            {
                return false;
            }

            dimBindings.Add(binding);
        }

        // 4. Verify and rewrite all WHERE filter columns onto exposed, clear-access Dimension columns on mvTable.
        string? rewrittenWhereSql = null;
        if (plan.Where is not null && !string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            if (!TryRewriteWhereForMetricView(plan, modelsByName, mvTable, mvDecision, viewGrain, out rewrittenWhereSql))
            {
                return false;
            }
        }

        // 5. Verify any row-filter / tenant columns on mvDecision are exposed dimensions on mvTable.
        if (mvDecision is not null && !AreRowFilterColumnsExposedDimensions(mvTable, mvDecision))
        {
            return false;
        }

        // 6. When k-anonymity (> 1) is required on an acceleration metric view, verify an eligible count measure exists on mvTable.
        // Direct metric view backing tables enforce MetricViewCountMeasure in MetricViewStatementGuard inside the SQL rewriter.
        int estimatedMinGroup = plan.ResolvedMinGroupSize?.Value ?? EstimateRequiredMinGroupSize(plan, mvTable, callerHasRowReadEquivalent, defaultMinGroupSize);
        if (!isDirectBackingView && estimatedMinGroup > 1 && !HasEligibleCountMeasure(mvTable, mvDecision))
        {
            return false;
        }

        mapping = new MetricViewQueryMapping(
            mvTable,
            mvDecision,
            measureToViewColumn,
            dimBindings,
            rewrittenWhereSql,
            callerHasRowReadEquivalent,
            isDirectBackingView);
        return true;
    }

    private static List<DbtMetric> CollectRelevantMetrics(SemanticQueryPlan plan)
    {
        var list = new List<DbtMetric>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in plan.RequestedMetrics)
        {
            if (seen.Add(m.Name))
            {
                list.Add(m);
            }
        }

        if (plan.MeasureToSourceMetric is not null)
        {
            foreach (var m in plan.MeasureToSourceMetric.Values)
            {
                if (seen.Add(m.Name))
                {
                    list.Add(m);
                }
            }
        }

        return list;
    }

    private static bool TryResolveDimensionColumn(
        string requestedDim,
        SemanticQueryPlan plan,
        Dictionary<string, DbtSemanticModel> modelsByName,
        TableMetadata mvTable,
        TableAccessDecision? mvDecision,
        string? viewGrain,
        out MetricViewDimensionBinding? binding)
    {
        binding = null;
        string? effectiveGrain = null;
        bool isTime = SemanticTimeGrainHelper.TryParseDimensionRef(requestedDim, plan.InvolvedModels, out var timeRef) && timeRef is not null;

        DbtSemanticModel ownerModel;
        string leafName;
        string? qualifiedBaseName = null;
        string? physicalExpr = null;

        if (isTime && timeRef is not null)
        {
            var ownerName = timeRef.IsMetricTime
                ? plan.AnchorModel.Name
                : plan.DimensionToModel.TryGetValue(requestedDim, out var qm) ? qm
                : plan.DimensionToModel.TryGetValue(timeRef.QualifiedBaseName, out var qbm) ? qbm
                : plan.DimensionToModel.TryGetValue(timeRef.BaseDimensionName, out var bm) ? bm
                : plan.AnchorModel.Name;
            ownerModel = modelsByName.GetValueOrDefault(ownerName, plan.AnchorModel);
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel)
                : ownerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            leafName = timeRef.BaseDimensionName;
            qualifiedBaseName = timeRef.QualifiedBaseName;
            physicalExpr = timeDim?.ColumnExpr ?? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, timeRef.BaseDimensionName);
            effectiveGrain = timeRef.Grain ?? timeDim?.TimeGranularity ?? plan.TimeGranularity;
            if (!string.IsNullOrWhiteSpace(effectiveGrain) && SemanticTimeGrainHelper.IsStandardGranularity(effectiveGrain))
            {
                effectiveGrain = SemanticTimeGrainHelper.NormalizeGranularity(effectiveGrain);
            }
            else
            {
                effectiveGrain = null;
            }

            var mvTimeCol = FindDimensionColumn(
                mvTable,
                requestedDim,
                qualifiedBaseName,
                leafName,
                timeDim?.Name,
                physicalExpr);
            if (mvTimeCol is null)
            {
                return false;
            }

            if (mvDecision is not null && mvDecision.GetEffectiveColumnAccess(mvTimeCol.ColumnName, mvTable) != ColumnAccessLevel.Clear)
            {
                return false;
            }

            var colGrain = MetricViewConsistencyChecker.ReadColumnMetaValue(
                mvTimeCol, "autheris.grain", "grain", "autheris.time_granularity", "time_granularity") ?? viewGrain;
            bool alreadyAtGrain = false;
            if (!string.IsNullOrWhiteSpace(effectiveGrain))
            {
                if (!string.IsNullOrWhiteSpace(colGrain))
                {
                    if (!SemanticTimeGrainHelper.CanRollUp(colGrain, effectiveGrain))
                    {
                        return false;
                    }

                    alreadyAtGrain = string.Equals(
                        SemanticTimeGrainHelper.NormalizeGranularity(colGrain),
                        effectiveGrain,
                        StringComparison.OrdinalIgnoreCase);
                }
            }

            binding = new MetricViewDimensionBinding(requestedDim, mvTimeCol.ColumnName, effectiveGrain, alreadyAtGrain);
            return true;
        }

        leafName = SemanticEntityJoinPlanner.StripEntityPrefix(requestedDim);
        var dimOwnerName = plan.DimensionToModel.TryGetValue(requestedDim, out var dq) ? dq
            : plan.DimensionToModel.TryGetValue(leafName, out var dl) ? dl
            : plan.AnchorModel.Name;
        ownerModel = modelsByName.GetValueOrDefault(dimOwnerName, plan.AnchorModel);
        physicalExpr = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leafName);

        var mvDimCol = FindDimensionColumn(mvTable, requestedDim, qualifiedBaseName: null, leafName, additionalName: null, physicalExpr);
        if (mvDimCol is null)
        {
            return false;
        }

        if (mvDecision is not null && mvDecision.GetEffectiveColumnAccess(mvDimCol.ColumnName, mvTable) != ColumnAccessLevel.Clear)
        {
            return false;
        }

        binding = new MetricViewDimensionBinding(requestedDim, mvDimCol.ColumnName, EffectiveTimeGrain: null, AlreadyAtRequestedGrain: false);
        return true;
    }

    private static TableColumn? FindDimensionColumn(
        TableMetadata mvTable,
        string requestedDim,
        string? qualifiedBaseName,
        string leafName,
        string? additionalName,
        string? physicalExpr)
    {
        var dims = mvTable.Columns
            .Where(c => c.Role == MetricViewColumnRole.Dimension && !c.DiscoveryHidden)
            .ToList();

        // 1. Explicit column meta mapping (autheris.dimension / dimension).
        foreach (var candidate in EnumerateNonEmpty(requestedDim, qualifiedBaseName, leafName, additionalName))
        {
            var byMeta = dims.FirstOrDefault(c =>
                string.Equals(
                    MetricViewConsistencyChecker.ReadColumnMetaValue(c, "autheris.dimension", "dimension"),
                    candidate,
                    StringComparison.OrdinalIgnoreCase));
            if (byMeta is not null)
            {
                return byMeta;
            }
        }

        // 2. Column name matching requestedDim, qualifiedBaseName, leafName, additionalName (resolved time dim), or physicalExpr.
        foreach (var candidate in EnumerateNonEmpty(requestedDim, qualifiedBaseName, leafName, additionalName, physicalExpr))
        {
            var byName = dims.FirstOrDefault(c => string.Equals(c.ColumnName, candidate, StringComparison.OrdinalIgnoreCase));
            if (byName is not null)
            {
                return byName;
            }
        }

        return null;
    }

    private static bool TryRewriteWhereForMetricView(
        SemanticQueryPlan plan,
        Dictionary<string, DbtSemanticModel> modelsByName,
        TableMetadata mvTable,
        TableAccessDecision? mvDecision,
        string? viewGrain,
        out string? rewrittenWhereSql)
    {
        rewrittenWhereSql = null;
        var where = plan.Where!;
        var colsToCheck = new HashSet<string>(where.ReferencedColumns, StringComparer.OrdinalIgnoreCase);

        // Also parse the predicate with FastSqlEngine to ensure no un-declared column references sneak past ReferencedColumns.
        if (!ExtractPredicateColumnNames(where.SqlPredicate, colsToCheck))
        {
            // Also extract using fallback column extraction against all involved tables.
            foreach (var tbl in plan.ResolvedTables.Values)
            {
                foreach (var c in DataApiFilterTranslator.ExtractReferencedColumns(where.SqlPredicate, tbl))
                {
                    colsToCheck.Add(c);
                }
            }
        }

        var mappings = new Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawCol in colsToCheck)
        {
            if (string.IsNullOrWhiteSpace(rawCol))
            {
                continue;
            }

            if (!TryResolveDimensionColumn(
                    rawCol,
                    plan,
                    modelsByName,
                    mvTable,
                    mvDecision,
                    viewGrain,
                    out var binding) || binding is null)
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(binding.EffectiveTimeGrain) &&
                !binding.AlreadyAtRequestedGrain &&
                SemanticTimeGrainHelper.TryParseDimensionRef(rawCol, plan.InvolvedModels, out var tr) &&
                tr is { Grain: not null })
            {
                var truncExpr = $"DATE_TRUNC('{binding.EffectiveTimeGrain}', \"{binding.ViewColumnName.Replace("\"", "\"\"", StringComparison.Ordinal)}\")";
                mappings[rawCol] = new SemanticSqlColumnQualifier.ColumnTarget(null, truncExpr);
            }
            else
            {
                mappings[rawCol] = new SemanticSqlColumnQualifier.ColumnTarget(null, binding.ViewColumnName);
            }
        }

        rewrittenWhereSql = mappings.Count > 0
            ? SemanticSqlColumnQualifier.Rewrite(where.SqlPredicate, mappings, quotePlainIdentifiers: true)
            : where.SqlPredicate;
        return true;
    }

    private static bool ExtractPredicateColumnNames(string predicate, HashSet<string> cols)
    {
        try
        {
            var (tree, _) = FastSqlEngine.Default.Parse($"SELECT 1 WHERE {predicate}".AsMemory(), null, default);
            var stmt = new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false, EnforceReadOnlyQueries = true }).BuildStatement(tree);
            if (stmt is SelectStatement { Body: QuerySpecification { Where: { } whereExpr } })
            {
                CollectExpressionColumnRefs(whereExpr, cols);
                return true;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Fall back to DataApiFilterTranslator column extraction.
        }

        return false;
    }

    private static void CollectExpressionColumnRefs(Expression expr, HashSet<string> cols) =>
        MetricViewStatementGuard.CollectColumnNames(expr, cols);

    private static bool AreRowFilterColumnsExposedDimensions(TableMetadata mvTable, TableAccessDecision decision)
    {
        var exposedDims = mvTable.Columns
            .Where(c => !c.DiscoveryHidden && c.Role == MetricViewColumnRole.Dimension)
            .Select(c => c.ColumnName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(mvTable.TenantColumnName) && !exposedDims.Contains(mvTable.TenantColumnName))
        {
            return false;
        }

        if (!decision.HasRowFilter)
        {
            return true;
        }

        try
        {
            var policyFunctions = SqlFunctionAllowlists.BuildForPolicy(TargetSqlDialect.Databricks, null);
            if (!DecisionRowFilter.TryResolveExpression(decision, policyFunctions, out var expr, FastSqlEngine.Default))
            {
                return true;
            }

            var referenced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectExpressionColumnRefs(expr, referenced);
            return referenced.All(exposedDims.Contains);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    private static int EstimateRequiredMinGroupSize(
        SemanticQueryPlan plan,
        TableMetadata mvTable,
        bool callerHasRowReadEquivalent,
        int defaultMinGroupSize)
    {
        if (callerHasRowReadEquivalent &&
            mvTable.EffectiveNonPersonal &&
            !ClassificationMetadata.IsTableSensitive(mvTable) &&
            (mvTable.EffectiveMinGroupSize is null or <= 1))
        {
            return plan.MinGroupSizeOverride ?? 1;
        }

        return Math.Max(
            Math.Max(1, defaultMinGroupSize),
            Math.Max(plan.MinGroupSizeOverride ?? 1, mvTable.EffectiveMinGroupSize ?? 1));
    }

    private static bool HasEligibleCountMeasure(TableMetadata mvTable, TableAccessDecision? decision)
    {
        var countColName = mvTable.Table.MetricViewCountMeasure;
        if (string.IsNullOrWhiteSpace(countColName))
        {
            return false;
        }

        var col = mvTable.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, countColName, StringComparison.OrdinalIgnoreCase));
        if (col is null || col.DiscoveryHidden || col.Role != MetricViewColumnRole.Measure)
        {
            return false;
        }

        return decision is null || decision.GetEffectiveColumnAccess(col.ColumnName, mvTable) == ColumnAccessLevel.Clear;
    }

    private static IEnumerable<string> EnumerateNonEmpty(params string?[] candidates)
    {
        foreach (var c in candidates)
        {
            if (!string.IsNullOrWhiteSpace(c))
            {
                yield return c.Trim();
            }
        }
    }
}
