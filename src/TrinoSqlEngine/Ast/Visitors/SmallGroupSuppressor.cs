namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;

/// <summary>
/// Withholds small groups of a grouped read inside the database (<see cref="SmallGroupSuppression"/>). The verified statement becomes an inner query
/// over all its groups; around it, a group below the minimum is left out, and when there is one, so is the smallest of the other groups: otherwise
/// the group that is left out follows from a total. The HAVING condition, the order and the limit of the client apply afterwards, so none of them hides
/// that there was a small group. Among groups of the same size the values of the group key decide, in the order the semantic layer uses; no order of
/// the client decides which one is withheld. A window function would count the groups that are left out, so it is refused.
/// </summary>
internal static class SmallGroupSuppressor
{
    private const string Prefix = "__autheris_g";
    private static readonly SqlIdentifier Source = new(Prefix, IsQuoted: true);

    public static SqlStatement Apply(SqlStatement statement, SmallGroupSuppression rule)
    {
        if (statement is not SelectStatement { With: null, Body: QuerySpecification query } select)
        {
            throw new SecurityException("Small groups can only be withheld in a single grouped query.");
        }

        var items = query.Projections.Select(static p => p as ColumnSelectItem ?? throw new SecurityException("Small groups cannot be withheld behind a wildcard.")).ToList();
        if (AstReflection.Collect<FunctionCallExpression>(select).Any(static f => f.Window is not null))
        {
            throw new SecurityException("A window function reads the small groups that are withheld.");
        }

        var count = items.FindIndex(i => string.Equals(i.Alias?.Value, rule.CountAlias, StringComparison.OrdinalIgnoreCase));
        if (count < 0)
        {
            throw new SecurityException("The size of the groups is not part of the statement.");
        }

        var groupBy = query.GroupBy is { IsAll: true }
            ? new GroupByClause([.. items.Select(static i => i.Expression).Where(static e => e is not LiteralExpression && !ContainsMeasure(e))])
            : query.GroupBy;
        if (groupBy is null or { GroupingExpressions.Count: 0, AdvancedElements: null or { Count: 0 } })
        {
            return statement; // one row about everything: it is withheld or not, there is nothing to subtract it from
        }

        var inner = items.Select(static (item, i) => new ColumnSelectItem(item.Expression, Name(i))).ToList();
        var order = select.OrderBy is null ? null : new OrderByClause([.. select.OrderBy.Elements.Select(e => e with { Expression = Ordered(e.Expression, items, inner) })]);
        Expression? having = null;
        if (query.Having is { } condition)
        {
            having = Column(inner.Count);
            inner.Add(new ColumnSelectItem(condition, Name(inner.Count)));
        }

        var key = groupBy.GroupingExpressions.Where(static e => e is not LiteralExpression)
            .OrderBy(static e => (e as ColumnReference)?.Name.SimpleName, StringComparer.OrdinalIgnoreCase).ThenBy(AstFingerprint.Compute, StringComparer.Ordinal)
            .Select(e => KeyText(InnerColumn(e, inner))).ToList();
        var size = Column(count);
        var minimum = Number(rule.Minimum);
        Expression enough = new BinaryExpression(size, BinaryOperator.GreaterThanOrEqual, minimum);
        var (least, rank) = (Column(inner.Count), Column(inner.Count + 1));
        List<Expression> ranking = [size, .. key.Count > 1 ? [Call("ARRAY_JOIN", Call("SORT_ARRAY", Call("ARRAY", [.. key])), Text("."))] : Array.Empty<Expression>(), .. key];
        List<SelectItem> measured =
        [
            .. Enumerable.Range(0, inner.Count).Select(static i => new ColumnSelectItem(Column(i), Name(i))),
            new ColumnSelectItem(Call("MIN", new CaseExpression(null, [new WhenClause(enough, size)], Number(0))) with { Window = new WindowSpecification(null, null) }, Name(inner.Count)),
            new ColumnSelectItem(
                Call("ROW_NUMBER") with
                {
                    Window = new WindowSpecification(
                        [new CaseExpression(null, [new WhenClause(enough, Number(1))], Number(0))],
                        new OrderByClause([.. ranking.Select(static e => new OrderByElement(e))]))
                },
                Name(inner.Count + 1)),
        ];

        Expression kept = new BinaryExpression(enough, BinaryOperator.And, new ParenthesizedExpression(new BinaryExpression(
            new BinaryExpression(least, BinaryOperator.GreaterThan, Number(0)), BinaryOperator.Or, new BinaryExpression(rank, BinaryOperator.GreaterThan, Number(1)))));
        return new SelectStatement(
            null,
            new QuerySpecification(
                query.Distinct,
                [.. items.Select(static (item, i) => new ColumnSelectItem(Column(i), OutputName(item, i)))],
                From(From(query with { Distinct = false, Projections = inner, GroupBy = groupBy, Having = null }, measured)),
                having is null ? kept : new BinaryExpression(kept, BinaryOperator.And, having),
                null,
                null),
            order,
            select.Pagination);
    }

    /// <summary>The place of an order expression in the result, or a column of the inner query that holds it. An alias of the select list comes first.</summary>
    private static Expression Ordered(Expression expression, List<ColumnSelectItem> items, List<ColumnSelectItem> inner)
    {
        if (expression is LiteralExpression)
        {
            return expression; // already a place in the result
        }

        var place = expression is ColumnReference { Name.Parts: [var name] } ? AliasIndex(items, name.Value) : -1;
        if (place < 0)
        {
            var text = AstFingerprint.Compute(expression);
            place = items.FindIndex(i => AstFingerprint.Compute(i.Expression) == text);
        }

        if (place >= 0)
        {
            return Number(place + 1);
        }

        inner.Add(new ColumnSelectItem((Expression)new AliasResolver(items).Visit(expression), Name(inner.Count)));
        return Column(inner.Count - 1);
    }

    /// <summary>The column of the inner query that holds a group expression.</summary>
    private static ColumnReference InnerColumn(Expression expression, List<ColumnSelectItem> inner)
    {
        var text = AstFingerprint.Compute(expression);
        var place = inner.FindIndex(i => AstFingerprint.Compute(i.Expression) == text);
        if (place < 0)
        {
            place = inner.Count;
            inner.Add(new ColumnSelectItem(expression, Name(place)));
        }

        return Column(place);
    }

    /// <summary>One value of the group key as text whose order does not depend on a collation. The semantic layer writes the same text.</summary>
    private static CaseExpression KeyText(Expression value) => new(
        null,
        [new WhenClause(new UnaryExpression(UnaryOperator.IsNull, value), Text("0"))],
        Call("CONCAT", Text("1"), Call("HEX", new CastExpression(value, "varchar"))));

    private static int AliasIndex(List<ColumnSelectItem> items, string name) => items.FindIndex(i => string.Equals(i.Alias?.Value, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>The name the result column has without the inner query.</summary>
    private static SqlIdentifier OutputName(ColumnSelectItem item, int index) => item.Alias ?? item.Expression switch
    {
        ColumnReference column => new SqlIdentifier(column.Name.SimpleName, IsQuoted: true),
        FunctionCallExpression { Arguments: [ColumnReference argument] } call => new SqlIdentifier($"{call.Name.SimpleName.ToLowerInvariant()}({argument.Name.SimpleName})", IsQuoted: true),
        _ => new SqlIdentifier($"_col{index}", IsQuoted: true)
    };

    private static QuerySpecification From(QuerySpecification source, List<SelectItem> projections) => new(false, projections, From(source), null, null, null);

    private static SubqueryTableSource From(QuerySpecification source) => new(new SelectStatement(null, source, null, null), Source);

    private static SqlIdentifier Name(int index) => new(Prefix + index.ToString(System.Globalization.CultureInfo.InvariantCulture), IsQuoted: true);

    private static ColumnReference Column(int index) => new(new SqlQualifiedName([Name(index)]));

    private static LiteralExpression Number(long value) => new(value, LiteralType.Integer);

    private static LiteralExpression Text(string value) => new(value, LiteralType.String);

    private static FunctionCallExpression Call(string name, params Expression[] arguments) => new(new SqlQualifiedName(name), arguments);

    private static bool ContainsMeasure(Expression expression) =>
        AstReflection.Collect<FunctionCallExpression>(expression).Any(static f => string.Equals(f.Name.SimpleName, "measure", StringComparison.OrdinalIgnoreCase));

    private sealed class AliasResolver(List<ColumnSelectItem> items) : SqlAstRewriter
    {
        public AliasResolver()
            : this([])
        {
        }

        public override SqlNode VisitColumnReference(ColumnReference node) =>
            node.Name.Parts is [var name] && AliasIndex(items, name.Value) is var index and >= 0 ? new ParenthesizedExpression(items[index].Expression) : node;
    }
}
