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

    /// <summary>HAVING over the selected columns only, and ORDER BY items that are supported expressions and not positions.</summary>
    internal static void EnsureHavingAndOrderBy(Expression? having, OrderByClause? orderBy, IReadOnlyList<SemanticProjectionColumn> projections)
    {
        if (having is not null)
        {
            EnsureHavingUsesOutputs(having, projections.Select(static p => p.OutputName).ToList());
        }

        foreach (var element in orderBy?.Elements ?? [])
        {
            EnsureSupported(element.Expression, "ORDER BY clause");
            EnsureOrderItemIsNotPosition(element.Expression);
        }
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
    internal static void EnsureHavingUsesOutputs(Expression having, IReadOnlyCollection<string> outputNames)
    {
        var columns = new ColumnCollector();
        columns.Visit(having);
        foreach (var column in columns.Names)
        {
            if (!column.StartsWith("__param_", StringComparison.OrdinalIgnoreCase) && !Contains(outputNames, column))
            {
                throw Refusal("HAVING may reference only selected columns; select the column or its alias.");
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

    private static WebSqlPolicyException Refusal(string message) => new(message, UnsupportedCode);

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
