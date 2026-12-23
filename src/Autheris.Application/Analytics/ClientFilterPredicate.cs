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
            var (expression, columns) = Normalize(predicateText);
            var emitted = Emit(expression);
            var referenced = columns.Concat(additionalColumns ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var constrained = AstSecurityVisitor.ExtractSingleTableConstrainedColumns(emitted, catalogColumns ?? columns);
            // The columns are mapped to the catalog spelling when the clause is planned (the planner passes its column resolver), so the
            // quoted identifiers of the emitted text match the source's own spelling.
            return TableFilterClause.FromTrinoText(emitted, referenced) with
            {
                ConstrainedColumns = constrained,
                TrinoSqlFactory = resolve => Emit(new ColumnSpellingRewriter(resolve).Rewrite(expression))
            };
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
            Normalize(predicateText);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false;
        }
    }

    private static (Expression Expression, IReadOnlyList<string> Columns) Normalize(string predicateText)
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
        return (expression, collector.Columns.ToList());
    }

    internal static string Emit(Expression predicate) => Emit(predicate, new Dictionary<string, PolicyValue>());

    /// <summary>Emits <paramref name="predicate"/> whose <see cref="PolicyParameterExpression"/> nodes are bound by name from <paramref name="values"/>.</summary>
    internal static string Emit(Expression predicate, IReadOnlyDictionary<string, PolicyValue> values) =>
        new PolicyPredicateRenderer().Render(PolicyPredicate.Create(predicate, values), TargetSqlDialect.Ansi, "t").Sql;

    /// <summary>Replaces each column name with the spelling the resolver returns (the catalog spelling); unknown names stay as written.</summary>
    private sealed class ColumnSpellingRewriter(Func<string, string> resolve) : SqlAstRewriter
    {
        public Expression Rewrite(Expression expression) => (Expression)Visit(expression);

        public override SqlNode Visit(SqlNode node)
        {
            if (node is ColumnReference { Name.Parts: { Count: > 0 } parts } column)
            {
                var last = parts[^1];
                var resolved = resolve(last.Value);
                if (!string.IsNullOrEmpty(resolved) && !string.Equals(resolved, last.Value, StringComparison.Ordinal))
                {
                    var renamed = new List<SqlIdentifier>(parts) { [^1] = last with { Value = resolved, IsQuoted = true } };
                    return column with { Name = new SqlQualifiedName(renamed) };
                }
            }

            return base.Visit(node);
        }
    }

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
