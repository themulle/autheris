namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The rules for time conditions of a semantic metric query: time grain validation, which cumulative and offset metrics can be computed, which
/// time conditions may be applied to the finished groups instead of the rows, and that application. All of it is pure over the query shape.
/// </summary>
internal static class SemanticTimeConditionRules
{
    internal static void ValidateTimeGranularities(
        DbtMetric metric,
        string? requestTimeGranularity,
        IReadOnlyList<string>? groupBy,
        TableFilterClause? where,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        var ownerModel = TryFindMetricAnchorModel(metric, allModels);
        var defaultTimeDim = ownerModel is not null
            ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel, metric)
            : null;

        if (!string.IsNullOrWhiteSpace(requestTimeGranularity))
        {
            SemanticTimeGrainHelper.ValidateGrainAllowed(requestTimeGranularity, metric, defaultTimeDim, nameof(requestTimeGranularity));
        }

        if (groupBy is { Count: > 0 })
        {
            foreach (var dim in groupBy)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, allModels, out var timeRef) &&
                    timeRef is not null &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    var specificDim = timeRef.IsMetricTime
                        ? defaultTimeDim
                        : FindTimeDimensionAcrossModels(timeRef.BaseDimensionName, ownerModel, allModels);
                    SemanticTimeGrainHelper.ValidateGrainAllowed(timeRef.Grain, metric, specificDim, nameof(groupBy));
                }
            }
        }

        if (where?.ReferencedColumns is { Count: > 0 })
        {
            foreach (var col in where.ReferencedColumns)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(col, allModels, out var timeRef) &&
                    timeRef is not null &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    var specificDim = timeRef.IsMetricTime
                        ? defaultTimeDim
                        : FindTimeDimensionAcrossModels(timeRef.BaseDimensionName, ownerModel, allModels);
                    SemanticTimeGrainHelper.ValidateGrainAllowed(timeRef.Grain, metric, specificDim, nameof(where));
                }
            }
        }
    }

    internal static void ValidateInvolvedModelTimeGranularities(
        IEnumerable<DbtMetric> dependencyMetrics,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        string? requestTimeGranularity,
        IReadOnlyList<string>? groupBy,
        TableFilterClause? where)
    {
        var grains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(requestTimeGranularity))
        {
            grains.Add(requestTimeGranularity.Trim());
        }

        if (groupBy is { Count: > 0 })
        {
            foreach (var dim in groupBy)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, involvedModels, out var timeRef) &&
                    timeRef is { IsMetricTime: true } &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    grains.Add(timeRef.Grain);
                }
            }
        }

        if (where?.ReferencedColumns is { Count: > 0 })
        {
            foreach (var col in where.ReferencedColumns)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(col, involvedModels, out var timeRef) &&
                    timeRef is { IsMetricTime: true } &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    grains.Add(timeRef.Grain);
                }
            }
        }

        if (grains.Count == 0)
        {
            return;
        }

        foreach (var grain in grains)
        {
            foreach (var depMetric in dependencyMetrics)
            {
                var owner = TryFindMetricAnchorModel(depMetric, involvedModels);
                var timeDim = owner is not null
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(owner, depMetric)
                    : null;
                SemanticTimeGrainHelper.ValidateGrainAllowed(grain, depMetric, timeDim);
            }

            foreach (var mdl in involvedModels)
            {
                if (mdl.Measures.Count == 0 && !dependencyMetrics.Any(m => string.Equals(m.AggregationParams?.SemanticModel, mdl.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var timeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(mdl);
                if (timeDim is not null && dependencyMetrics.FirstOrDefault() is { } firstMetric)
                {
                    if (timeDim.AllowedTimeGranularities is { Count: > 0 } dimAllowed &&
                        !dimAllowed.Any(g => string.Equals(g?.Trim(), grain.Trim(), StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new SemanticTimeGrainNotAllowedException(
                            $"Time granularity '{grain}' is not permitted for time dimension '{timeDim.Name}' on model '{mdl.Name}'.");
                    }

                    if (!string.IsNullOrWhiteSpace(timeDim.TimeGranularity) &&
                        !SemanticTimeGrainHelper.CanRollUp(timeDim.TimeGranularity, grain))
                    {
                        throw new SemanticTimeGrainNotAllowedException(
                            $"Time granularity '{grain}' is finer than base granularity '{timeDim.TimeGranularity}' on time dimension '{timeDim.Name}'.");
                    }
                }
            }
        }
    }

    private static DbtSemanticModel? TryFindMetricAnchorModel(DbtMetric metric, IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (metric.AggregationParams is { } ap)
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Meta.TryGetValue("model", out var metaModel) || metric.Meta.TryGetValue("semantic_model", out metaModel))
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, metaModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Measures.Count > 0)
        {
            return allModels.FirstOrDefault(m =>
                m.Measures.Any(ms => string.Equals(ms.Name, metric.Measures[0], StringComparison.OrdinalIgnoreCase)));
        }

        return allModels.FirstOrDefault();
    }

    private static DbtDimension? FindTimeDimensionAcrossModels(
        string dimName,
        DbtSemanticModel? preferredModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (preferredModel is not null)
        {
            var onPreferred = preferredModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase));
            if (onPreferred is not null)
            {
                return onPreferred;
            }
        }

        return allModels
            .SelectMany(m => m.Dimensions)
            .FirstOrDefault(d => string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase));
    }

    internal static void EnsureCumulativeMetricsComputable(
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> allModels,
        string? timeGranularity)
    {
        if (!evalPlan.HasCumulativeMetrics)
        {
            return;
        }

        var timeColumn = SemanticMetricEvaluator.FindTimeDimensionInGroupBy(groupBy, allModels);
        string? groupGrain = null;
        if (timeColumn is not null && SemanticTimeGrainHelper.TryParseDimensionRef(timeColumn, allModels, out var timeRef) && timeRef is not null)
        {
            groupGrain = timeRef.Grain ?? FindTimeDimension(timeRef, allModels)?.TimeGranularity ?? timeGranularity;
        }

        foreach (var step in evalPlan.Evaluations)
        {
            if (step.Kind != SemanticEvaluationKind.Cumulative)
            {
                continue;
            }

            var (_, measures) = SemanticMetricQueryService.ResolveModelAndMeasures(step.Metric, allModels);
            if (SemanticCumulativeRules.FindNonAdditiveAggregation(step.Metric, measures) is { } aggregation)
            {
                throw new ArgumentException(
                    $"The cumulative metric '{step.Metric.Name}' uses the aggregation '{aggregation}', which cannot be accumulated across periods.");
            }

            SemanticCumulativeRules.EnsureComputable(step.Metric, timeColumn, groupGrain);
        }
    }

    internal static void EnsureTimeDimensionForOffsets(
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (!evalPlan.HasOffsetInputs)
        {
            return;
        }

        bool hasTimeInGroupBy = groupBy is { Count: > 0 } &&
            groupBy.Any(d => SemanticTimeGrainHelper.TryParseDimensionRef(d, allModels, out _));
        if (!hasTimeInGroupBy)
        {
            throw new ArgumentException("Metrics with offset_window or offset_to_grain require a time dimension in GROUP BY.", nameof(groupBy));
        }
    }

    internal static (TableFilterClause? ExecutionWhere, Expression? PostTimeWhereAst) PartitionWhereForTimeWindowedEvaluation(
        TableFilterClause? requestWhere,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        string? timeGranularity)
    {
        if (requestWhere is null || string.IsNullOrWhiteSpace(requestWhere.SqlPredicate))
        {
            return (requestWhere, null);
        }

        bool hasTimeDimInGroupBy = groupBy is { Count: > 0 } &&
            groupBy.Any(d => SemanticTimeGrainHelper.TryParseDimensionRef(d, involvedModels, out _));
        bool needsTimeWindowedEval = evalPlan.HasCumulativeMetrics || evalPlan.HasOffsetInputs;

        // Time conditions stay in the SQL of the backend, which filters the rows before they are grouped. Only cumulative and offset
        // metrics need the rows outside the filtered window first, so only then is a condition applied to the finished groups.
        if (!hasTimeDimInGroupBy || !needsTimeWindowedEval)
        {
            return (requestWhere, null);
        }

        Expression? parsedPredicate;
        try
        {
            var probeSql = $"SELECT 1 WHERE {requestWhere.SqlPredicate}";
            var (tree, _) = FastSqlEngine.Default.Parse(probeSql.AsMemory(), null, default);
            var stmt = new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false, EnforceReadOnlyQueries = true }).BuildStatement(tree);
            parsedPredicate = (stmt as SelectStatement)?.Body is QuerySpecification qs ? qs.Where : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // If the predicate uses syntax outside FastSqlEngine, fail closed by keeping it on the backend.
            return (requestWhere, null);
        }

        if (parsedPredicate is null)
        {
            return (requestWhere, null);
        }

        var conjuncts = new List<Expression>();
        FlattenAndConjuncts(parsedPredicate, conjuncts);

        var timeConjuncts = new List<Expression>();
        var nonTimeConjuncts = new List<Expression>();
        var timeCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nonTimeCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var conj in conjuncts)
        {
            var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectColumnReferences(conj, cols);
            bool referencesTime = cols.Any(c => SemanticTimeGrainHelper.TryParseDimensionRef(c, involvedModels, out _));
            if (referencesTime)
            {
                timeConjuncts.Add(conj);
                timeCols.UnionWith(cols);
            }
            else
            {
                nonTimeConjuncts.Add(conj);
                nonTimeCols.UnionWith(cols);
            }
        }

        if (timeConjuncts.Count == 0)
        {
            return (requestWhere, null);
        }

        foreach (var conj in timeConjuncts)
        {
            EnsureConjunctRunsOnGroupKey(conj, groupBy!, involvedModels, timeGranularity);
        }

        // Fail closed on masked or unavailable columns in the post-evaluation time filter before running any backend query.
        ValidatePostFilterColumnAccess(timeCols, involvedModels, resolvedTables, tableDecisions);

        var postTimeAst = CombineWithAnd(timeConjuncts);
        if (nonTimeConjuncts.Count == 0)
        {
            return (null, postTimeAst);
        }

        var nonTimeAst = CombineWithAnd(nonTimeConjuncts);
        var usedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var renderedNonTime = SemanticWebSqlParser.RenderExpressionSql(nonTimeAst, requestWhere.Parameters, nonTimeCols, usedParams);
        var nonTimeClause = new TableFilterClause(renderedNonTime, usedParams, nonTimeCols.ToList())
        {
            ConstrainedColumns = nonTimeCols.ToList(),
            TrinoSqlFactory = _ => renderedNonTime
        };

        return (nonTimeClause, postTimeAst);
    }

    private const string TimeConditionRefusal =
        "With cumulative or offset metrics, a time condition must use only the grouped time dimension at the same or a coarser grain, in comparisons, BETWEEN, IN, IS NULL, NOT, AND and OR.";

    /// <summary>
    /// A condition that is applied to the finished groups instead of the rows must have the same value for every row of a group: it may
    /// use only time columns, each the grouped time dimension at the same or a coarser grain than the group key, and only
    /// operators the in-memory evaluation supports. Anything else is refused.
    /// </summary>
    private static void EnsureConjunctRunsOnGroupKey(
        Expression conjunct,
        IReadOnlyList<string> groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        string? timeGranularity)
    {
        var shape = new PostFilterShapeVisitor();
        shape.Visit(conjunct);
        if (!shape.Supported)
        {
            throw new ArgumentException(TimeConditionRefusal);
        }

        foreach (var col in shape.Columns)
        {
            if (!SemanticTimeGrainHelper.TryParseDimensionRef(col, involvedModels, out var condRef) || condRef is null)
            {
                throw new ArgumentException(TimeConditionRefusal);
            }

            if (FindGroupTimeColumn(condRef, groupBy, involvedModels, out var groupRef) is null)
            {
                throw new ArgumentException(TimeConditionRefusal);
            }

            var groupGrain = groupRef!.Grain
                ?? FindTimeDimension(groupRef, involvedModels)?.TimeGranularity
                ?? timeGranularity;
            if (string.IsNullOrWhiteSpace(condRef.Grain))
            {
                // A condition without a grain compares the raw value; it holds for a group only when the group key is the raw value too.
                if (!string.IsNullOrWhiteSpace(groupGrain))
                {
                    throw new ArgumentException(TimeConditionRefusal);
                }
            }
            else if (!SemanticTimeGrainHelper.IsStandardGranularity(condRef.Grain) ||
                     (!string.IsNullOrWhiteSpace(groupGrain) && !SemanticTimeGrainHelper.CanRollUp(groupGrain, condRef.Grain)))
            {
                throw new ArgumentException(TimeConditionRefusal);
            }
        }
    }

    private static string? FindGroupTimeColumn(
        SemanticTimeDimensionRef condRef,
        IReadOnlyList<string> groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        out SemanticTimeDimensionRef? groupRef)
    {
        foreach (var g in groupBy)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(g, involvedModels, out var candidate) &&
                candidate is not null &&
                candidate.IsMetricTime == condRef.IsMetricTime &&
                string.Equals(candidate.BaseDimensionName, condRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase))
            {
                groupRef = candidate;
                return g;
            }
        }

        groupRef = null;
        return null;
    }

    private static DbtDimension? FindTimeDimension(SemanticTimeDimensionRef reference, IReadOnlyList<DbtSemanticModel> models)
    {
        foreach (var model in models)
        {
            var dim = reference.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, reference.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            if (dim is not null)
            {
                return dim;
            }
        }

        return null;
    }

    private sealed class PostFilterShapeVisitor : TrinoSqlEngine.Ast.Visitors.SqlAstRewriter
    {
        public bool Supported { get; private set; } = true;

        public HashSet<string> Columns { get; } = new(StringComparer.OrdinalIgnoreCase);

        public override SqlNode Visit(SqlNode node)
        {
            switch (node)
            {
                case ColumnReference col:
                    Columns.Add(col.Name.SimpleName);
                    break;
                case BinaryExpression bin:
                    Supported &= bin.Operator is BinaryOperator.And or BinaryOperator.Or or BinaryOperator.Equal or BinaryOperator.NotEqual or
                        BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual;
                    break;
                case UnaryExpression un:
                    Supported &= un.Operator is UnaryOperator.Not or UnaryOperator.IsNull or UnaryOperator.IsNotNull;
                    break;
                case ParenthesizedExpression or InListExpression or BetweenExpression or LiteralExpression or ParameterReference:
                    break;
                case Expression:
                    Supported = false;
                    break;
            }

            return base.Visit(node);
        }
    }

    private static void ValidatePostFilterColumnAccess(
        HashSet<string> cols,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        foreach (var col in cols)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(col, involvedModels, out var timeRef) && timeRef is not null)
            {
                foreach (var model in involvedModels)
                {
                    var timeDim = timeRef.IsMetricTime
                        ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                        : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                    if (timeDim is null)
                    {
                        continue;
                    }

                    CheckPhysicalColumnAccess(timeDim.ColumnExpr, model, resolvedTables, tableDecisions);
                }

                continue;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(col);
            bool foundAny = false;
            foreach (var model in involvedModels)
            {
                var phys = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(model, leaf);
                if (resolvedTables.TryGetValue(model.Name, out var tbl) && tbl.GetColumn(phys) is not null)
                {
                    foundAny = true;
                    CheckPhysicalColumnAccess(phys, model, resolvedTables, tableDecisions);
                }
            }

            if (!foundAny)
            {
                throw new AggregationColumnUnavailableException();
            }
        }
    }

    private static void CheckPhysicalColumnAccess(
        string physCol,
        DbtSemanticModel model,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        if (!resolvedTables.TryGetValue(model.Name, out var tbl) ||
            !tableDecisions.TryGetValue(model.Name, out var decision))
        {
            return;
        }

        if (!SemanticSqlColumnQualifier.IsPlainIdentifier(physCol))
        {
            return;
        }

        var colMeta = tbl.GetColumn(physCol) ?? throw new AggregationColumnUnavailableException();
        var access = decision.GetEffectiveColumnAccess(colMeta.ColumnName, tbl);
        if (access == ColumnAccessLevel.Mask)
        {
            throw new MaskedAggregationException(
                colMeta.ColumnName,
                $"Filtering on masked column '{colMeta.ColumnName}' in an aggregation query is forbidden.");
        }

        if (access != ColumnAccessLevel.Clear)
        {
            throw new AggregationColumnUnavailableException();
        }
    }

    internal static IReadOnlyList<AggregationGroupRow> ApplyPostTimeWhereFilter(
        IReadOnlyList<AggregationGroupRow> rows,
        Expression timeWhereAst,
        IReadOnlyDictionary<string, object?>? parameters,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels)
    {
        if (rows.Count == 0)
        {
            return rows;
        }

        var referencedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        CollectColumnReferences(timeWhereAst, referencedCols);

        var flatRows = new List<Dictionary<string, object?>>(rows.Count);
        var groupColumnFor = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var refCol in referencedCols)
        {
            groupColumnFor[refCol] = SemanticTimeGrainHelper.TryParseDimensionRef(refCol, involvedModels, out var condRef) && condRef is not null
                ? FindGroupTimeColumn(condRef, groupBy ?? [], involvedModels, out _)
                : null;
        }

        foreach (var row in rows)
        {
            var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, v) in row.GroupKey) dict[k] = v;
            foreach (var (k, v) in row.Aggregates) dict[k] = v;

            foreach (var refCol in referencedCols)
            {
                if (dict.ContainsKey(refCol) ||
                    groupColumnFor[refCol] is not { } groupCol ||
                    !row.GroupKey.TryGetValue(groupCol, out var timeVal) ||
                    !SemanticTimeGrainHelper.TryParseDimensionRef(refCol, involvedModels, out var refTime) ||
                    refTime is null)
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(refTime.Grain) &&
                    SemanticTimeGrainHelper.IsStandardGranularity(refTime.Grain) &&
                    SemanticTimeGrainHelper.TryParseTemporalValue(timeVal, out var dto))
                {
                    var trunc = SemanticTimeGrainHelper.TruncateToGrain(dto, refTime.Grain);
                    dict[refCol] = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(trunc, refTime.Grain);
                }
                else
                {
                    dict[refCol] = timeVal;
                }
            }

            flatRows.Add(dict);
        }

        var survivingIndices = new List<int>();
        var emptyWindows = new Dictionary<Expression, object?[]>(ReferenceEqualityComparer.Instance);
        for (int i = 0; i < flatRows.Count; i++)
        {
            if (SemanticPostProcessor.EvaluateExpression(timeWhereAst, flatRows[i], i, parameters, emptyWindows) is true)
            {
                survivingIndices.Add(i);
            }
        }

        return survivingIndices.Select(idx => rows[idx]).ToList();
    }

    private static void FlattenAndConjuncts(Expression expr, List<Expression> target)
    {
        while (expr is ParenthesizedExpression p) expr = p.Expression;
        if (expr is BinaryExpression { Operator: BinaryOperator.And } and)
        {
            FlattenAndConjuncts(and.Left, target);
            FlattenAndConjuncts(and.Right, target);
            return;
        }

        target.Add(expr);
    }

    private static Expression CombineWithAnd(List<Expression> conjuncts)
    {
        var current = conjuncts[0];
        for (int i = 1; i < conjuncts.Count; i++)
        {
            current = new BinaryExpression(current, BinaryOperator.And, conjuncts[i]);
        }

        return current;
    }

    private static void CollectColumnReferences(Expression expr, HashSet<string> cols)
    {
        switch (expr)
        {
            case ColumnReference col:
                if (!col.Name.SimpleName.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
                {
                    cols.Add(col.Name.SimpleName);
                }

                break;
            case ParenthesizedExpression p:
                CollectColumnReferences(p.Expression, cols);
                break;
            case UnaryExpression u:
                CollectColumnReferences(u.Operand, cols);
                break;
            case BinaryExpression b:
                CollectColumnReferences(b.Left, cols);
                CollectColumnReferences(b.Right, cols);
                break;
            case InListExpression il:
                CollectColumnReferences(il.Operand, cols);
                foreach (var it in il.Items) CollectColumnReferences(it, cols);
                break;
            case BetweenExpression bt:
                CollectColumnReferences(bt.Operand, cols);
                CollectColumnReferences(bt.Lower, cols);
                CollectColumnReferences(bt.Upper, cols);
                break;
            case LikeExpression lk:
                CollectColumnReferences(lk.Operand, cols);
                CollectColumnReferences(lk.Pattern, cols);
                break;
            case FunctionCallExpression fn:
                foreach (var a in fn.Arguments) CollectColumnReferences(a, cols);
                break;
            case CastExpression c:
                CollectColumnReferences(c.Operand, cols);
                break;
        }
    }
}
