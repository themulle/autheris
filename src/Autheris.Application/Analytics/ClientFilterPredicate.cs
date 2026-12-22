namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Exceptions;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>
/// The one entry point for free-text filter predicates that a client sends to the metric and aggregation endpoints. The text is parsed
/// as exactly one boolean expression under the strict token rules (no comments, end of input after the expression), must not contain a
/// subquery, and is re-emitted from the syntax tree; the referenced columns are taken from the tree. Anything else is refused with
/// <see cref="GatewayInvalidQueryException"/>. The text that is planned later is the re-emitted text, never the text the client sent.
/// </summary>
public static class ClientFilterPredicate
{
    public const string InvalidMessage = "The filter expression is not valid.";

    /// <summary>
    /// A filter clause for a free-text predicate; throws <see cref="GatewayInvalidQueryException"/> when the text is not one plain predicate.
    /// <paramref name="additionalColumns"/> are columns the caller found by its own means (added to the columns of the tree);
    /// <paramref name="catalogColumns"/> are the table's columns (default: the columns of the tree) for the constrained-column set.
    /// </summary>
    public static TableFilterClause Parse(string predicateText, IEnumerable<string>? additionalColumns = null, IEnumerable<string>? catalogColumns = null)
    {
        ArgumentNullException.ThrowIfNull(predicateText);
        try
        {
            var emitted = Normalize(predicateText, out var columns);
            var referenced = columns.Concat(additionalColumns ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var constrained = AstSecurityVisitor.ExtractSingleTableConstrainedColumns(emitted, catalogColumns ?? columns);
            return TableFilterClause.FromTrinoText(emitted, referenced) with { ConstrainedColumns = constrained };
        }
        catch (GatewayInvalidQueryException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new GatewayInvalidQueryException(InvalidMessage, "INVALID_QUERY_OPTION", ex);
        }
    }

    /// <summary>Returns a stored (dbt) metric filter unchanged when it is one plain predicate (or blank); throws <see cref="ArgumentException"/> otherwise.</summary>
    public static string RequirePlain(string predicateText) =>
        string.IsNullOrWhiteSpace(predicateText) || IsPlainPredicate(predicateText)
            ? predicateText
            : throw new ArgumentException("A stored metric filter is not a plain predicate.", nameof(predicateText));

    /// <summary>
    /// Whether a stored (dbt) metric filter is exactly one plain predicate under the same rules. The stored text itself is planned
    /// unchanged (it is parenthesised where it is combined), so a valid stored filter keeps its spelling.
    /// </summary>
    public static bool IsPlainPredicate(string predicateText)
    {
        try
        {
            Normalize(predicateText, out _);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    private static string Normalize(string predicateText, out IReadOnlyList<string> columns)
    {
        if (string.IsNullOrWhiteSpace(predicateText))
        {
            throw new GatewayInvalidQueryException(InvalidMessage);
        }

        var (tree, _) = FastSqlEngine.Default.ParseExpression(predicateText.AsMemory(), SqlTokenSecurityOptions.Strict);
        var expression = new SqlAstBuilder(new AstBuilderOptions
        {
            EnforceReadOnlyQueries = true,
            EnforceFunctionPolicy = false, // the governed compile of the planned statement applies the function policy
            RejectTimeTravelQueries = true
        }).BuildStandaloneExpression(tree);

        if (PolicyPredicateSubqueryDetector.ContainsSubquery(expression))
        {
            throw new GatewayInvalidQueryException(InvalidMessage);
        }

        var collector = new ColumnCollector();
        collector.Visit(expression);
        columns = collector.Columns.ToList();
        return Emit(expression);
    }

    private static string Emit(Expression predicate) =>
        new PolicyPredicateRenderer().Render(PolicyPredicate.Create(predicate, new Dictionary<string, PolicyValue>()), TargetSqlDialect.Ansi, "t").Sql;

    private sealed class ColumnCollector : SqlAstRewriter
    {
        public HashSet<string> Columns { get; } = new(StringComparer.OrdinalIgnoreCase);

        public override SqlNode Visit(SqlNode node)
        {
            if (node is ColumnReference column)
            {
                Columns.Add(column.Name.SimpleName);
            }

            return base.Visit(node);
        }
    }
}
