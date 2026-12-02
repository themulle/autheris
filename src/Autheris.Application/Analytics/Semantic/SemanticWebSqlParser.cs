namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Parsed representation of a WebSQL query targeting the semantic layer (<c>semantic.metrics</c>,
/// <c>semantic.&lt;model&gt;</c>, or <c>semantic.&lt;tenant_schema&gt;.&lt;model&gt;</c>), including
/// optional outer <c>view</c> wrapper (<c>WHERE</c>, <c>ORDER BY</c>, <c>COUNT(*)</c>).
/// </summary>
public sealed record ParsedSemanticWebSql(
    string? ExplicitModelName,
    IReadOnlyList<string> RequestedMetrics,
    IReadOnlyList<string> GroupByDimensions,
    IReadOnlyList<SemanticProjectionColumn> Projections,
    TableFilterClause? InnerWhere,
    Expression? Having,
    OrderByClause? InnerOrderBy,
    int? InnerLimit,
    long? InnerOffset,
    bool IsOuterViewWrapper,
    bool IsOuterTotalCount,
    Expression? OuterWhere,
    OrderByClause? OuterOrderBy,
    int? OuterLimit,
    long? OuterOffset,
    IReadOnlyDictionary<string, object?> MergedParameters,
    bool Certified,
    IReadOnlyList<string> UncertifiedColumns,
    string? TimeGranularity = null,
    IReadOnlyList<TableOrderBy>? InnerPushableOrderBy = null,
    int? InnerPushableLimit = null,
    string? PreferredBackend = null);

/// <summary>
/// Detects and parses WebSQL queries targeting the semantic layer using <see cref="SqlAstBuilder"/>.
/// Supports bound parameters, optional filters (<c>(@p IS NULL OR col = @p)</c>), <c>MEASURE()</c>,
/// ad-hoc expressions over metrics, post-processing window functions, and <c>view</c>-wrapped queries.
/// </summary>
public static partial class SemanticWebSqlParser
{
    public const string UnifiedMetricsTable = "metrics";
    public const string ViewGroupingNotSupportedCode = "SEMANTIC_VIEW_GROUPING_NOT_SUPPORTED";
    public const string TimeGrainNotAllowedCode = SemanticTimeGrainNotAllowedException.ErrorCodeConst;

    [GeneratedRegex(@"\bFROM\s+(?:""?semantic""?\.)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SemanticFromPattern();

    [GeneratedRegex(@"/\*\+\s*(?:semantic_backend|backend)\s*\(\s*([A-Za-z0-9_\-]+)\s*\)\s*\*/", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BackendHintPattern();

    /// <summary>Fast pre-check before full AST parsing.</summary>
    public static bool IsSemanticQuery(string? sql) =>
        !string.IsNullOrWhiteSpace(sql) && SemanticFromPattern().IsMatch(sql);

    public static ParsedSemanticWebSql Parse(
        GovernedSqlQueryRequest request,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        IReadOnlyList<DbtSemanticModel> catalogModels)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(catalogMetrics);
        ArgumentNullException.ThrowIfNull(catalogModels);

        GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);
        var mergedParameters = GovernedSqlExecutionService.MergeGatewayParameters(request)
            ?? new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        // Validate that every @param referenced in the SQL is supplied in parameters (missing parameter fails closed).
        var referencedParams = ExtractReferencedParameterNames(request.Sql);
        var suppliedParams = new HashSet<string>(
            mergedParameters.Keys.Select(k => k.TrimStart('@')),
            StringComparer.OrdinalIgnoreCase);
        if (request.GatewayParameters is not null)
        {
            foreach (var gk in request.GatewayParameters.Keys)
            {
                suppliedParams.Add(gk.TrimStart('@'));
            }
        }

        foreach (var paramName in referencedParams)
        {
            if (!suppliedParams.Contains(paramName))
            {
                throw new GovernedSqlException(GovernedSqlErrorCodes.ParameterMissing, default(TargetSqlDialect));
            }
        }

        var normalizedSql = GovernedSqlExecutionService.NormalizeClientParameters(
            request.Sql,
            mergedParameters,
            request.GatewayParameters,
            out _);

        string? preferredBackend = ExtractPreferredBackendHint(request.Sql);

        SqlStatement statement;
        try
        {
            var (tree, _) = FastSqlEngine.Default.Parse(normalizedSql.AsMemory(), null, default);
            statement = new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false, EnforceReadOnlyQueries = true }).BuildStatement(tree);
        }
        catch (WebSqlPolicyException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new WebSqlPolicyException("The semantic SQL statement is not supported.");
        }

        if (statement is not SelectStatement topSelect)
        {
            throw new WebSqlPolicyException("Only SELECT statements are permitted against the semantic layer.");
        }

        if (topSelect.Body is not QuerySpecification topSpec)
        {
            throw new WebSqlPolicyException("Set operations are not permitted directly against the semantic layer.");
        }

        // Check if this is an outer view wrapper: SELECT ... FROM (SELECT ... FROM semantic.<x>) AS v ...
        bool isOuterView = false;
        bool isOuterTotalCount = false;
        Expression? outerWhere = null;
        OrderByClause? outerOrderBy = null;
        int? outerLimit = null;
        long? outerOffset = null;

        QuerySpecification innerSpec;
        OrderByClause? innerOrderBy;
        PaginationClause? innerPagination;

        if (topSpec.From is SubqueryTableSource sub &&
            sub.Subquery.Body is QuerySpecification subSpec &&
            TryExtractSemanticTable(subSpec.From, out var subModelName))
        {
            if (IsOuterViewGroupingOrAggregating(topSpec))
            {
                throw new WebSqlPolicyException(
                    "view.groupBy and view.aggregates are not supported over semantic layer queries; specify the desired grain directly in the semantic query GROUP BY.",
                    ViewGroupingNotSupportedCode);
            }

            isOuterView = true;
            isOuterTotalCount = IsTotalCountWrapper(topSpec);
            outerWhere = ReduceOptionalFilters(topSpec.Where, mergedParameters);
            outerOrderBy = topSelect.OrderBy;
            (outerLimit, outerOffset) = ExtractPagination(topSelect.Pagination);

            innerSpec = subSpec;
            innerOrderBy = sub.Subquery.OrderBy;
            innerPagination = sub.Subquery.Pagination;
        }
        else if (topSpec.From is SubqueryTableSource groupedCountSub &&
                 groupedCountSub.Subquery.Body is QuerySpecification midSpec &&
                 midSpec.From is SubqueryTableSource innerSub &&
                 innerSub.Subquery.Body is QuerySpecification innerInnerSpec &&
                 TryExtractSemanticTable(innerInnerSpec.From, out _))
        {
            throw new WebSqlPolicyException(
                "view.groupBy and view.aggregates are not supported over semantic layer queries; specify the desired grain directly in the semantic query GROUP BY.",
                ViewGroupingNotSupportedCode);
        }
        else if (TryExtractSemanticTable(topSpec.From, out subModelName))
        {
            innerSpec = topSpec;
            innerOrderBy = topSelect.OrderBy;
            innerPagination = topSelect.Pagination;
        }
        else
        {
            throw new WebSqlPolicyException("The query does not target a valid semantic layer surface.");
        }

        // Validate projections: wildcard is forbidden on the semantic surface.
        var allDimensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "metric_time" };
        foreach (var model in catalogModels)
        {
            foreach (var d in model.Dimensions) allDimensions.Add(d.Name);
            foreach (var e in model.Entities) allDimensions.Add(e.Name);
        }

        var projections = new List<SemanticProjectionColumn>();
        var requestedMetrics = new List<string>();
        var uncertifiedColumns = new List<string>();
        int autoColIndex = 0;

        foreach (var item in innerSpec.Projections)
        {
            if (item is WildcardSelectItem)
            {
                throw new WebSqlPolicyException("SELECT * is not permitted against the semantic layer; select explicit metrics and dimensions.");
            }

            if (item is not ColumnSelectItem colItem)
            {
                continue;
            }

            autoColIndex++;
            var outputName = ResolveProjectionName(colItem, autoColIndex);
            var exprMetrics = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectReferencedMetrics(colItem.Expression, catalogMetrics, exprMetrics);
            foreach (var m in exprMetrics)
            {
                if (!requestedMetrics.Contains(m, StringComparer.OrdinalIgnoreCase))
                {
                    requestedMetrics.Add(m);
                }
            }

            var (isCertified, isMetric, isWindow) = ClassifyProjection(colItem.Expression, catalogMetrics, allDimensions);
            if (!isCertified)
            {
                uncertifiedColumns.Add(outputName);
            }

            projections.Add(new SemanticProjectionColumn(outputName, colItem.Expression, isCertified, isMetric, isWindow));
        }

        // Extract GROUP BY dimensions.
        var groupByDims = new List<string>();
        if (innerSpec.GroupBy is { GroupingExpressions.Count: > 0 })
        {
            foreach (var gExpr in innerSpec.GroupBy.GroupingExpressions)
            {
                if (gExpr is ColumnReference gCol)
                {
                    var name = gCol.Name.SimpleName;
                    if (!groupByDims.Contains(name, StringComparer.OrdinalIgnoreCase))
                    {
                        groupByDims.Add(name);
                    }
                }
            }
        }
        else
        {
            // If no explicit GROUP BY was written, infer dimensions from certified non-metric projections.
            foreach (var proj in projections)
            {
                if (!proj.IsMetric && !proj.IsWindowOrPostProcess && proj.Expression is ColumnReference cr)
                {
                    var name = cr.Name.SimpleName;
                    if (!catalogMetrics.ContainsKey(name) && !groupByDims.Contains(name, StringComparer.OrdinalIgnoreCase))
                    {
                        groupByDims.Add(name);
                    }
                }
            }
        }

        // Reduce optional filters (@p IS NULL OR col = @p) in WHERE and render safe TableFilterClause.
        var reducedInnerWhere = ReduceOptionalFilters(innerSpec.Where, mergedParameters);
        TableFilterClause? whereClause = null;
        if (reducedInnerWhere is not null)
        {
            whereClause = BuildWhereClause(reducedInnerWhere, mergedParameters);
        }

        var (innerLimit, innerOffset) = ExtractPagination(innerPagination);
        var reducedHaving = ReduceOptionalFilters(innerSpec.Having, mergedParameters);
        var timeGranularity = ValidateAndResolveTimeGrain(
            groupByDims,
            projections,
            whereClause,
            requestedMetrics,
            catalogMetrics,
            catalogModels);

        var pushableOrderBy = ExtractPushableOrderBy(innerOrderBy, projections, groupByDims, requestedMetrics);
        int? pushableLimit = innerLimit is > 0 &&
                             reducedHaving is null &&
                             (innerOffset is null or <= 0) &&
                             !projections.Any(static p => p.IsWindowOrPostProcess) &&
                             (innerOrderBy is null || pushableOrderBy is not null)
            ? innerLimit
            : null;

        return new ParsedSemanticWebSql(
            ExplicitModelName: subModelName,
            RequestedMetrics: requestedMetrics,
            GroupByDimensions: groupByDims,
            Projections: projections,
            InnerWhere: whereClause,
            Having: reducedHaving,
            InnerOrderBy: innerOrderBy,
            InnerLimit: innerLimit,
            InnerOffset: innerOffset,
            IsOuterViewWrapper: isOuterView,
            IsOuterTotalCount: isOuterTotalCount,
            OuterWhere: outerWhere,
            OuterOrderBy: outerOrderBy,
            OuterLimit: outerLimit,
            OuterOffset: outerOffset,
            MergedParameters: mergedParameters,
            Certified: uncertifiedColumns.Count == 0,
            UncertifiedColumns: uncertifiedColumns,
            TimeGranularity: timeGranularity,
            InnerPushableOrderBy: pushableOrderBy,
            InnerPushableLimit: pushableLimit,
            PreferredBackend: preferredBackend);
    }

    private static string? ExtractPreferredBackendHint(string? sql)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            return null;
        }

        var match = BackendHintPattern().Match(sql);
        if (!match.Success)
        {
            return null;
        }

        var rawBackend = match.Groups[1].Value;
        try
        {
            return SemanticMetricQueryService.NormalizePreferredBackend(rawBackend);
        }
        catch (ArgumentException ex)
        {
            throw new WebSqlPolicyException(ex.Message, "SEMANTIC_BACKEND_UNAVAILABLE");
        }
    }

    private static bool TryExtractSemanticTable(TableSource? from, out string? explicitModelName)
    {
        explicitModelName = null;
        if (from is not NamedTableSource named)
        {
            return false;
        }

        var parts = named.Name.Parts.Select(p => p.Value).ToList();
        if (parts.Count < 2 || !string.Equals(parts[0], SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (parts.Count == 2)
        {
            explicitModelName = string.Equals(parts[1], UnifiedMetricsTable, StringComparison.OrdinalIgnoreCase)
                ? null
                : parts[1];
            return true;
        }

        if (parts.Count == 3)
        {
            explicitModelName = string.Equals(parts[2], UnifiedMetricsTable, StringComparison.OrdinalIgnoreCase)
                ? null
                : parts[2];
            return true;
        }

        return false;
    }

    private static bool IsOuterViewGroupingOrAggregating(QuerySpecification outerSpec)
    {
        if (outerSpec.GroupBy is { GroupingExpressions.Count: > 0 } || outerSpec.Having is not null)
        {
            return true;
        }

        if (IsTotalCountWrapper(outerSpec))
        {
            return false;
        }

        bool isPlainWildcard = outerSpec.Projections.Count == 1 && outerSpec.Projections[0] is WildcardSelectItem;
        return !isPlainWildcard;
    }

    private static bool IsTotalCountWrapper(QuerySpecification outerSpec) =>
        outerSpec.Projections.Count == 1 &&
        outerSpec.Projections[0] is ColumnSelectItem c &&
        c.Expression is FunctionCallExpression fn &&
        string.Equals(fn.Name.SimpleName, "count", StringComparison.OrdinalIgnoreCase) &&
        (fn.IsStar || fn.Arguments.Count == 0);

    private static (bool IsCertified, bool IsMetric, bool IsWindow) ClassifyProjection(
        Expression expr,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        HashSet<string> allDimensions)
    {
        if (SemanticPostProcessor.ContainsWindowFunction(expr))
        {
            return (false, false, true);
        }

        if (expr is ParenthesizedExpression p)
        {
            return ClassifyProjection(p.Expression, catalogMetrics, allDimensions);
        }

        if (expr is FunctionCallExpression fn &&
            string.Equals(fn.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase) &&
            fn.Arguments.Count == 1 &&
            fn.Arguments[0] is ColumnReference mRef)
        {
            return (true, true, false);
        }

        if (expr is ColumnReference col)
        {
            var leaf = col.Name.SimpleName;
            if (catalogMetrics.ContainsKey(leaf))
            {
                return (true, true, false);
            }

            if (allDimensions.Contains(leaf) || allDimensions.Contains(SemanticEntityJoinPlanner.StripEntityPrefix(leaf)))
            {
                return (true, false, false);
            }

            // Unknown bare column: treated as dimension (checked during governance/model resolution).
            return (true, false, false);
        }

        // Any arithmetic, CASE, or function expression over metrics is an ad-hoc calculation -> certified: false!
        return (false, false, false);
    }

    private static void CollectReferencedMetrics(
        Expression expr,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        HashSet<string> metrics)
    {
        switch (expr)
        {
            case FunctionCallExpression fn when string.Equals(fn.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase) &&
                                                fn.Arguments.Count == 1 &&
                                                fn.Arguments[0] is ColumnReference cr:
                metrics.Add(cr.Name.SimpleName);
                break;

            case ColumnReference col:
                if (catalogMetrics.ContainsKey(col.Name.SimpleName))
                {
                    metrics.Add(col.Name.SimpleName);
                }

                break;

            case FunctionCallExpression fn:
                foreach (var arg in fn.Arguments) CollectReferencedMetrics(arg, catalogMetrics, metrics);
                if (fn.Window?.PartitionBy is not null)
                {
                    foreach (var p in fn.Window.PartitionBy) CollectReferencedMetrics(p, catalogMetrics, metrics);
                }

                if (fn.Window?.OrderBy is not null)
                {
                    foreach (var o in fn.Window.OrderBy.Elements) CollectReferencedMetrics(o.Expression, catalogMetrics, metrics);
                }

                break;

            case BinaryExpression bin:
                CollectReferencedMetrics(bin.Left, catalogMetrics, metrics);
                CollectReferencedMetrics(bin.Right, catalogMetrics, metrics);
                break;

            case UnaryExpression un:
                CollectReferencedMetrics(un.Operand, catalogMetrics, metrics);
                break;

            case ParenthesizedExpression p:
                CollectReferencedMetrics(p.Expression, catalogMetrics, metrics);
                break;

            case CastExpression c:
                CollectReferencedMetrics(c.Operand, catalogMetrics, metrics);
                break;

            case CaseExpression cs:
                if (cs.Operand is not null) CollectReferencedMetrics(cs.Operand, catalogMetrics, metrics);
                foreach (var w in cs.WhenClauses)
                {
                    CollectReferencedMetrics(w.Condition, catalogMetrics, metrics);
                    CollectReferencedMetrics(w.Result, catalogMetrics, metrics);
                }

                if (cs.ElseResult is not null) CollectReferencedMetrics(cs.ElseResult, catalogMetrics, metrics);
                break;
        }
    }

    private static string ResolveProjectionName(ColumnSelectItem item, int index)
    {
        if (item.Alias is not null && !string.IsNullOrWhiteSpace(item.Alias.Value))
        {
            return item.Alias.Value;
        }

        if (item.Expression is ColumnReference col)
        {
            return col.Name.SimpleName;
        }

        if (item.Expression is FunctionCallExpression fn &&
            string.Equals(fn.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase) &&
            fn.Arguments.Count == 1 &&
            fn.Arguments[0] is ColumnReference mRef)
        {
            return mRef.Name.SimpleName;
        }

        return $"_col{index}";
    }

    /// <summary>
    /// Reduces optional filter patterns <c>(@p IS NULL OR predicate)</c> and <c>(predicate OR @p IS NULL)</c>:
    /// when <c>@p</c> is bound to <c>null</c>, the entire disjunction becomes tautologically true and is dropped;
    /// when <c>@p</c> is non-null, the <c>@p IS NULL</c> branch is dropped and only <c>predicate</c> remains.
    /// </summary>
    internal static Expression? ReduceOptionalFilters(
        Expression? expr,
        IReadOnlyDictionary<string, object?> parameters)
    {
        if (expr is null) return null;

        switch (expr)
        {
            case ParenthesizedExpression p:
                var inner = ReduceOptionalFilters(p.Expression, parameters);
                return inner is null ? null : new ParenthesizedExpression(inner);

            case BinaryExpression { Operator: BinaryOperator.And } and:
                var leftAnd = ReduceOptionalFilters(and.Left, parameters);
                var rightAnd = ReduceOptionalFilters(and.Right, parameters);
                if (leftAnd is null) return rightAnd;
                if (rightAnd is null) return leftAnd;
                return and with { Left = leftAnd, Right = rightAnd };

            case BinaryExpression { Operator: BinaryOperator.Or } or:
                if (IsParameterIsNullCheck(or.Left, parameters, out bool leftIsNull))
                {
                    return leftIsNull ? null : ReduceOptionalFilters(or.Right, parameters);
                }

                if (IsParameterIsNullCheck(or.Right, parameters, out bool rightIsNull))
                {
                    return rightIsNull ? null : ReduceOptionalFilters(or.Left, parameters);
                }

                return or;

            default:
                return expr;
        }
    }

    private static bool IsParameterIsNullCheck(
        Expression expr,
        IReadOnlyDictionary<string, object?> parameters,
        out bool valueIsNull)
    {
        valueIsNull = false;
        while (expr is ParenthesizedExpression p) expr = p.Expression;

        if (expr is UnaryExpression { Operator: UnaryOperator.IsNull } un)
        {
            var operand = un.Operand;
            while (operand is ParenthesizedExpression p2) operand = p2.Expression;

            string? paramName = operand switch
            {
                ParameterReference pr => pr.Name,
                ColumnReference cr when cr.Name.SimpleName.StartsWith("__param_", StringComparison.OrdinalIgnoreCase) =>
                    cr.Name.SimpleName["__param_".Length..],
                _ => null
            };

            if (paramName is not null)
            {
                valueIsNull = LookupParameterValue(parameters, paramName) is null;
                return true;
            }
        }

        return false;
    }

    private static TableFilterClause BuildWhereClause(Expression expr, IReadOnlyDictionary<string, object?> parameters)
    {
        var referencedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var trinoSql = RenderExpressionAsSql(expr, parameters, referencedCols, usedParams);
        return new TableFilterClause(trinoSql, usedParams, referencedCols.ToList())
        {
            ConstrainedColumns = referencedCols.ToList(),
            TrinoSqlFactory = _ => trinoSql
        };
    }

    private static string RenderExpressionAsSql(
        Expression expr,
        IReadOnlyDictionary<string, object?> parameters,
        HashSet<string> referencedCols,
        Dictionary<string, object?> usedParams)
    {
        switch (expr)
        {
            case ParenthesizedExpression p:
                return $"({RenderExpressionAsSql(p.Expression, parameters, referencedCols, usedParams)})";

            case ColumnReference col:
            {
                var leaf = col.Name.SimpleName;
                if (leaf.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
                {
                    var pName = leaf["__param_".Length..];
                    var val = LookupParameterValue(parameters, pName);
                    usedParams[pName] = val;
                    return RenderLiteral(val);
                }

                referencedCols.Add(leaf);
                return leaf;
            }

            case ParameterReference pr:
            {
                var val = LookupParameterValue(parameters, pr.Name);
                usedParams[pr.Name] = val;
                return RenderLiteral(val);
            }

            case LiteralExpression lit:
                return lit.Type == LiteralType.Null ? "NULL" : RenderLiteral(lit.Value);

            case BinaryExpression bin:
            {
                var op = bin.Operator switch
                {
                    BinaryOperator.And => "AND",
                    BinaryOperator.Or => "OR",
                    BinaryOperator.Equal => "=",
                    BinaryOperator.NotEqual => "<>",
                    BinaryOperator.LessThan => "<",
                    BinaryOperator.LessThanOrEqual => "<=",
                    BinaryOperator.GreaterThan => ">",
                    BinaryOperator.GreaterThanOrEqual => ">=",
                    BinaryOperator.Add => "+",
                    BinaryOperator.Subtract => "-",
                    BinaryOperator.Multiply => "*",
                    BinaryOperator.Divide => "/",
                    _ => throw new WebSqlPolicyException("Unsupported operator in semantic WHERE predicate.")
                };
                return $"{RenderExpressionAsSql(bin.Left, parameters, referencedCols, usedParams)} {op} {RenderExpressionAsSql(bin.Right, parameters, referencedCols, usedParams)}";
            }

            case UnaryExpression un:
            {
                var operand = RenderExpressionAsSql(un.Operand, parameters, referencedCols, usedParams);
                return un.Operator switch
                {
                    UnaryOperator.IsNull => $"{operand} IS NULL",
                    UnaryOperator.IsNotNull => $"{operand} IS NOT NULL",
                    UnaryOperator.Not => $"NOT ({operand})",
                    UnaryOperator.Negate => $"-({operand})",
                    _ => operand
                };
            }

            case InListExpression inList:
            {
                var op = RenderExpressionAsSql(inList.Operand, parameters, referencedCols, usedParams);
                var items = inList.Items.Select(i => RenderExpressionAsSql(i, parameters, referencedCols, usedParams));
                var kw = inList.IsNotIn ? "NOT IN" : "IN";
                return $"{op} {kw} ({string.Join(", ", items)})";
            }

            case BetweenExpression between:
            {
                var op = RenderExpressionAsSql(between.Operand, parameters, referencedCols, usedParams);
                var lo = RenderExpressionAsSql(between.Lower, parameters, referencedCols, usedParams);
                var hi = RenderExpressionAsSql(between.Upper, parameters, referencedCols, usedParams);
                var kw = between.IsNotBetween ? "NOT BETWEEN" : "BETWEEN";
                return $"{op} {kw} {lo} AND {hi}";
            }

            case LikeExpression like:
            {
                var op = RenderExpressionAsSql(like.Operand, parameters, referencedCols, usedParams);
                var pat = RenderExpressionAsSql(like.Pattern, parameters, referencedCols, usedParams);
                var kw = like.IsNotLike ? "NOT LIKE" : "LIKE";
                return $"{op} {kw} {pat}";
            }

            default:
                throw new WebSqlPolicyException("Unsupported expression in semantic WHERE predicate.");
        }
    }

    private static string RenderLiteral(object? value) => value switch
    {
        null => "NULL",
        bool b => b ? "TRUE" : "FALSE",
        byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal =>
            Convert.ToString(value, CultureInfo.InvariantCulture) ?? "0",
        DateTimeOffset dto => $"'{dto.UtcDateTime:yyyy-MM-dd HH:mm:ss}'",
        DateTime dt => $"'{dt:yyyy-MM-dd HH:mm:ss}'",
        DateOnly d => $"'{d:yyyy-MM-dd}'",
        _ => "'" + (Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty).Replace("'", "''", StringComparison.Ordinal) + "'"
    };

    private static object? LookupParameterValue(IReadOnlyDictionary<string, object?> parameters, string name)
    {
        var trimmed = name.TrimStart('@');
        if (parameters.TryGetValue(trimmed, out var val) || parameters.TryGetValue("@" + trimmed, out val))
        {
            return val;
        }

        foreach (var (k, v) in parameters)
        {
            if (string.Equals(k.TrimStart('@'), trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return v;
            }
        }

        return null;
    }

    private static HashSet<string> ExtractReferencedParameterNames(string sql)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(sql) || sql.IndexOf('@', StringComparison.Ordinal) < 0)
        {
            return names;
        }

        SqlPlaceholderScanner.Replace(sql, name =>
        {
            names.Add(name);
            return null;
        });
        return names;
    }

    internal static string RenderExpressionSql(
        Expression expr,
        IReadOnlyDictionary<string, object?> parameters,
        HashSet<string> referencedCols,
        Dictionary<string, object?> usedParams) =>
        RenderExpressionAsSql(expr, parameters, referencedCols, usedParams);

    private static string? ValidateAndResolveTimeGrain(
        IReadOnlyList<string> groupByDims,
        IReadOnlyList<SemanticProjectionColumn> projections,
        TableFilterClause? whereClause,
        IReadOnlyList<string> requestedMetrics,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        IReadOnlyList<DbtSemanticModel> catalogModels)
    {
        var allRefs = new List<string>(groupByDims);
        foreach (var p in projections)
        {
            if (p.Expression is ColumnReference cr && !allRefs.Contains(cr.Name.SimpleName, StringComparer.OrdinalIgnoreCase))
            {
                allRefs.Add(cr.Name.SimpleName);
            }
        }

        if (whereClause?.ReferencedColumns is { Count: > 0 })
        {
            foreach (var wc in whereClause.ReferencedColumns)
            {
                if (!allRefs.Contains(wc, StringComparer.OrdinalIgnoreCase))
                {
                    allRefs.Add(wc);
                }
            }
        }

        string? primaryGrain = null;
        foreach (var colName in allRefs)
        {
            if (!SemanticTimeGrainHelper.TryParseDimensionRef(colName, catalogModels, out var timeRef) ||
                timeRef is null ||
                string.IsNullOrWhiteSpace(timeRef.Grain))
            {
                continue;
            }

            if (!SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain))
            {
                throw new WebSqlPolicyException(
                    $"Time granularity '{timeRef.Grain}' is not allowed.",
                    TimeGrainNotAllowedCode);
            }

            var normalized = SemanticTimeGrainHelper.NormalizeGranularity(timeRef.Grain);
            if (primaryGrain is null && groupByDims.Contains(colName, StringComparer.OrdinalIgnoreCase))
            {
                primaryGrain = normalized;
            }

            foreach (var metricName in requestedMetrics)
            {
                if (!catalogMetrics.TryGetValue(metricName, out var metric))
                {
                    continue;
                }

                ValidateMetricAndDependenciesGrain(normalized, metric, timeRef, catalogMetrics, catalogModels, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            }
        }

        return primaryGrain;
    }

    private static void ValidateMetricAndDependenciesGrain(
        string normalizedGrain,
        DbtMetric metric,
        SemanticTimeDimensionRef timeRef,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        IReadOnlyList<DbtSemanticModel> catalogModels,
        HashSet<string> visited)
    {
        if (!visited.Add(metric.Name))
        {
            return;
        }

        var ownerModel = ResolveMetricOwnerModel(metric, catalogModels);
        DbtDimension? timeDim = timeRef.IsMetricTime
            ? (ownerModel is not null ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel, metric) : null)
            : (ownerModel?.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase))
                ?? catalogModels.SelectMany(m => m.Dimensions).FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase)));

        try
        {
            SemanticTimeGrainHelper.ValidateGrainAllowed(normalizedGrain, metric, timeDim);
        }
        catch (SemanticTimeGrainNotAllowedException ex)
        {
            throw new WebSqlPolicyException(ex.Message, TimeGrainNotAllowedCode);
        }

        if (metric.Numerator is not null && catalogMetrics.TryGetValue(metric.Numerator.Name, out var numMetric))
        {
            ValidateMetricAndDependenciesGrain(normalizedGrain, numMetric, timeRef, catalogMetrics, catalogModels, visited);
        }

        if (metric.Denominator is not null && catalogMetrics.TryGetValue(metric.Denominator.Name, out var denMetric))
        {
            ValidateMetricAndDependenciesGrain(normalizedGrain, denMetric, timeRef, catalogMetrics, catalogModels, visited);
        }

        if (metric.InputMetrics is { Count: > 0 })
        {
            foreach (var input in metric.InputMetrics)
            {
                if (catalogMetrics.TryGetValue(input.Name, out var inputMetric))
                {
                    ValidateMetricAndDependenciesGrain(normalizedGrain, inputMetric, timeRef, catalogMetrics, catalogModels, visited);
                }
            }
        }
    }

    private static DbtSemanticModel? ResolveMetricOwnerModel(DbtMetric metric, IReadOnlyList<DbtSemanticModel> models)
    {
        if (metric.AggregationParams is { } ap)
        {
            return models.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Meta.TryGetValue("model", out var mm) || metric.Meta.TryGetValue("semantic_model", out mm))
        {
            return models.FirstOrDefault(m => string.Equals(m.Name, mm, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Measures.Count > 0)
        {
            return models.FirstOrDefault(m => m.Measures.Any(ms => string.Equals(ms.Name, metric.Measures[0], StringComparison.OrdinalIgnoreCase)));
        }

        return models.FirstOrDefault();
    }

    private static IReadOnlyList<TableOrderBy>? ExtractPushableOrderBy(
        OrderByClause? orderBy,
        IReadOnlyList<SemanticProjectionColumn> projections,
        IReadOnlyList<string> groupByDims,
        IReadOnlyList<string> requestedMetrics)
    {
        if (orderBy is null || orderBy.Elements.Count == 0)
        {
            return null;
        }

        var aliasToUnderlying = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var proj in projections)
        {
            if (proj.IsWindowOrPostProcess)
            {
                continue;
            }

            if (proj.Expression is ColumnReference cr)
            {
                aliasToUnderlying[proj.OutputName] = cr.Name.SimpleName;
            }
            else if (proj.Expression is FunctionCallExpression fn &&
                     string.Equals(fn.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase) &&
                     fn.Arguments.Count == 1 &&
                     fn.Arguments[0] is ColumnReference mcr)
            {
                aliasToUnderlying[proj.OutputName] = mcr.Name.SimpleName;
            }
        }

        var allowedTargets = new HashSet<string>(groupByDims, StringComparer.OrdinalIgnoreCase);
        allowedTargets.UnionWith(requestedMetrics);

        var result = new List<TableOrderBy>(orderBy.Elements.Count);
        foreach (var item in orderBy.Elements)
        {
            if (item.Expression is not ColumnReference cr)
            {
                return null;
            }

            var name = cr.Name.SimpleName;
            if (aliasToUnderlying.TryGetValue(name, out var underlying))
            {
                name = underlying;
            }

            if (!allowedTargets.Contains(name))
            {
                return null;
            }

            result.Add(new TableOrderBy(name, item.Direction == SortDirection.Descending));
        }

        return result;
    }

    private static (int? Limit, long? Offset) ExtractPagination(PaginationClause? pagination)
    {
        if (pagination is null)
        {
            return (null, null);
        }

        int? limit = pagination.Limit is LiteralExpression { Value: not null } limLit
            ? Convert.ToInt32(limLit.Value, CultureInfo.InvariantCulture)
            : null;
        long? offset = pagination.Offset is LiteralExpression { Value: not null } offLit
            ? Convert.ToInt64(offLit.Value, CultureInfo.InvariantCulture)
            : null;

        return (limit, offset);
    }
}
