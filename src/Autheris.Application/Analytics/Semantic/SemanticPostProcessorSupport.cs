namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>
/// The expressions the in-memory post-processor of semantic WebSQL computes correctly. Everything else is refused when the statement is
/// parsed, so a calculation never silently evaluates to NULL or to a different meaning than the SQL text states.
/// </summary>
internal static class SemanticPostProcessorSupport
{
    internal const string UnsupportedCode = "SEMANTIC_EXPRESSION_NOT_SUPPORTED";

    private static readonly HashSet<string> ScalarFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "measure", "coalesce", "nullif", "round", "abs"
    };

    private static readonly HashSet<string> RankingWindowFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "row_number", "rank", "dense_rank"
    };

    /// <summary>Window aggregates are computed over the whole partition, so they are supported only without ORDER BY and frame.</summary>
    private static readonly HashSet<string> PartitionWindowAggregates = new(StringComparer.OrdinalIgnoreCase)
    {
        "sum", "count", "avg"
    };

    internal static void EnsureSupported(Expression expression, string clause) =>
        new Checker(clause).Visit(expression);

    /// <summary>The expression itself, after it was checked against what the post-processor computes (null stays null).</summary>
    internal static Expression? Checked(Expression? expression, string clause)
    {
        if (expression is not null)
        {
            EnsureSupported(expression, clause);
        }

        return expression;
    }

    /// <summary>
    /// Every name that is evaluated over the result has a value there: the select list uses requested metrics and grouped dimensions, HAVING the
    /// selected columns, ORDER BY see <see cref="ResolveOrderBy"/>, and the filter and order of an outer view the selected columns. Any other name, for example a measure
    /// behind a metric, would silently evaluate to NULL and is refused. ORDER BY items are supported expressions and not positions.
    /// </summary>
    internal static void EnsureNamesHaveValues(
        IReadOnlyList<SemanticProjectionColumn> projections,
        IEnumerable<string> groupedDimensions,
        IEnumerable<string> requestedMetrics,
        Expression? having,
        OrderByClause? orderBy,
        Expression? outerWhere,
        OrderByClause? outerOrderBy)
    {
        List<string> values = [.. groupedDimensions, .. requestedMetrics];
        List<string> outputs = [.. projections.Select(static p => p.OutputName)];
        foreach (var projection in projections)
        {
            EnsureNamesAreIn(projection.Expression, values, "The select list may use only metrics and grouped dimensions in expressions; request the metric or group by the dimension.");
        }

        if (having is not null)
        {
            EnsureHavingUsesOutputs(having, outputs);
        }

        foreach (var element in orderBy?.Elements ?? [])
        {
            EnsureSupported(element.Expression, "ORDER BY clause");
            EnsureOrderItemIsNotPosition(element.Expression);
        }

        foreach (var element in outerOrderBy?.Elements ?? [])
        {
            EnsureSupported(element.Expression, "ORDER BY clause");
            EnsureOrderItemIsNotPosition(element.Expression);
            EnsureNamesAreIn(element.Expression, outputs, OuterNamesMessage);
        }

        if (outerWhere is not null)
        {
            EnsureNamesAreIn(outerWhere, outputs, OuterNamesMessage);
        }
    }

    /// <summary>The metric of <c>MEASURE(x)</c>, or null for any other expression.</summary>
    internal static string? MeasureName(Expression expression) =>
        expression is FunctionCallExpression { Window: null, Arguments: [ColumnReference metric] } fn && string.Equals(fn.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase)
            ? metric.Name.SimpleName
            : null;

    /// <summary>
    /// The ORDER BY over the selected columns, the only values the sort of the result sees: a metric or dimension that is selected under another
    /// name is replaced by that name. Null when a key is not selected and the metric query sorts by it (<paramref name="pushed"/>); a key that
    /// neither side can compute is refused, because it would sort by NULL.
    /// </summary>
    internal static OrderByClause? ResolveOrderBy(OrderByClause? orderBy, IReadOnlyList<SemanticProjectionColumn> projections, bool pushed)
    {
        if (orderBy is null)
        {
            return null;
        }

        var resolver = new OutputNameResolver(projections);
        List<OrderByElement> elements = [.. orderBy.Elements.Select(e => e with { Expression = (Expression)resolver.Visit(e.Expression) })];
        return !resolver.HasUnknownName ? orderBy with { Elements = elements }
            : pushed ? null
            : throw Refusal("ORDER BY may use only selected columns, or a metric or grouped dimension without an expression around it; select the column.");
    }

    /// <summary>A GROUP BY item must be a dimension name; a position or an expression is not evaluated and is refused.</summary>
    internal static void EnsureGroupingItemIsColumn(Expression grouping)
    {
        if (grouping is not ColumnReference)
        {
            throw Refusal("GROUP BY items must be dimension names; positions and expressions are not supported on the semantic layer.");
        }
    }

    /// <summary>An ORDER BY item that is a position (a number) is not evaluated and is refused.</summary>
    internal static void EnsureOrderItemIsNotPosition(Expression item)
    {
        if (item is LiteralExpression { Type: not LiteralType.Null })
        {
            throw Refusal("ORDER BY positions are not supported on the semantic layer; name the column.");
        }
    }

    /// <summary>HAVING is evaluated over the selected columns, so it may reference only the names the statement selects.</summary>
    internal static void EnsureHavingUsesOutputs(Expression having, IReadOnlyCollection<string> outputNames) =>
        EnsureNamesAreIn(having, outputNames, "HAVING may reference only selected columns; select the column or its alias.");

    private static void EnsureNamesAreIn(Expression expression, IReadOnlyCollection<string> names, string message)
    {
        var columns = new ColumnCollector();
        columns.Visit(expression);
        foreach (var column in columns.Names)
        {
            // the names the evaluation looks up: the column, then the column without its entity prefix
            if (!column.StartsWith("__param_", StringComparison.OrdinalIgnoreCase) && !Contains(names, column)
                && !Contains(names, SemanticEntityJoinPlanner.StripEntityPrefix(column)))
            {
                throw Refusal(message);
            }
        }
    }

    private static bool Contains(IReadOnlyCollection<string> names, string name)
    {
        foreach (var candidate in names)
        {
            if (string.Equals(candidate, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private const string OuterNamesMessage = "The filter and the order of a view over a semantic query may use only the selected columns.";

    private static WebSqlPolicyException Refusal(string message) => new(message, UnsupportedCode);

    /// <summary>Replaces the names of an expression by the names of the selected columns that hold their values.</summary>
    private sealed class OutputNameResolver : SqlAstRewriter
    {
        private readonly HashSet<string> _outputs;
        private readonly Dictionary<string, string> _outputOfSource = new(StringComparer.OrdinalIgnoreCase);

        public OutputNameResolver(IReadOnlyList<SemanticProjectionColumn> projections)
        {
            _outputs = new(projections.Select(static p => p.OutputName), StringComparer.OrdinalIgnoreCase);
            foreach (var projection in projections)
            {
                if ((MeasureName(projection.Expression) ?? (projection.Expression as ColumnReference)?.Name.SimpleName) is { } source)
                {
                    _outputOfSource.TryAdd(source, projection.OutputName);
                }
            }
        }

        public bool HasUnknownName { get; private set; }

        public override SqlNode Visit(SqlNode node)
        {
            switch (node)
            {
                case FunctionCallExpression function when MeasureName(function) is { } metric:
                    return Output(metric) ?? node;
                case ColumnReference column:
                    var name = column.Name.SimpleName;
                    if (name.StartsWith("__param_", StringComparison.OrdinalIgnoreCase) || _outputs.Contains(name))
                    {
                        return node;
                    }

                    // the name itself, then the name without its entity prefix, as the evaluation looks it up
                    var plain = _outputOfSource.ContainsKey(name) ? name : SemanticEntityJoinPlanner.StripEntityPrefix(name);
                    return plain != name && _outputs.Contains(plain) ? node : Output(plain) ?? node;
                default:
                    return base.Visit(node);
            }
        }

        private ColumnReference? Output(string source)
        {
            if (_outputOfSource.TryGetValue(source, out var output))
            {
                return new ColumnReference(new SqlQualifiedName([new SqlIdentifier(output)]));
            }

            HasUnknownName = true;
            return null;
        }
    }

    private sealed class ColumnCollector : SqlAstRewriter
    {
        public List<string> Names { get; } = [];

        public override SqlNode Visit(SqlNode node)
        {
            if (node is ColumnReference column)
            {
                Names.Add(column.Name.SimpleName);
            }

            return base.Visit(node);
        }
    }

    private sealed class Checker(string clause) : SqlAstRewriter
    {
        public override SqlNode Visit(SqlNode node)
        {
            switch (node)
            {
                case FunctionCallExpression fn:
                    CheckFunction(fn);
                    break;
                case BinaryExpression or UnaryExpression or ParenthesizedExpression or LiteralExpression or ColumnReference or
                    ParameterReference or CaseExpression or InListExpression or BetweenExpression or LikeExpression:
                    break;
                case CastExpression:
                    throw Refusal($"CAST is not supported in the {clause} of a semantic query.");
                case Expression:
                    throw Refusal($"This expression is not supported in the {clause} of a semantic query.");
            }

            return base.Visit(node);
        }

        private void CheckFunction(FunctionCallExpression fn)
        {
            var name = fn.Name.SimpleName;
            if (fn.Distinct || fn.Filter is not null || fn.OrderWithin is not null)
            {
                throw Refusal($"DISTINCT, FILTER and ORDER BY inside a function are not supported in the {clause} of a semantic query.");
            }

            if (fn.Window is not null && clause != "select list")
            {
                throw Refusal($"Window functions are not supported in the {clause} of a semantic query; select the function and use its alias.");
            }

            if (fn.Window is null)
            {
                if (!ScalarFunctions.Contains(name))
                {
                    throw Refusal($"This function is not supported in the {clause} of a semantic query; the supported functions are measure, coalesce, nullif, round and abs.");
                }

                return;
            }

            if (RankingWindowFunctions.Contains(name))
            {
                return;
            }

            if (PartitionWindowAggregates.Contains(name) && fn.Window.OrderBy is not { Elements.Count: > 0 } && fn.Window.Frame is null)
            {
                return;
            }

            throw Refusal($"This window function, or its ORDER BY or frame, is not supported in the {clause} of a semantic query; supported are ROW_NUMBER, RANK, DENSE_RANK and SUM, AVG, COUNT over the whole partition.");
        }
    }
}
