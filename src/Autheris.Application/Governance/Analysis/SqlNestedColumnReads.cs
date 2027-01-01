namespace Autheris.Application.Governance.Analysis;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The catalog columns that the nested blocks of a statement select: common table expressions, derived and lateral tables and scalar subqueries
/// of a select list. Their columns can reach the output under any name, so the answer errs on the side of too many: a column counts as soon as
/// a nested block selects it, and a name that several tables of its scope have counts for each of them.
/// </summary>
internal sealed class SqlNestedColumnReads
{
    private readonly IReadOnlyDictionary<string, TableMetadata> _tables;
    private readonly List<(TableMetadata Table, TableColumn Column)> _reads = [];

    private SqlNestedColumnReads(IReadOnlyDictionary<string, TableMetadata> tables) => _tables = tables;

    /// <param name="statement">The parsed statement.</param>
    /// <param name="tables">The tables of the statement by the name it uses for them.</param>
    public static IEnumerable<(TableMetadata Table, TableColumn Column)> Of(SqlStatement? statement, IReadOnlyDictionary<string, TableMetadata> tables)
    {
        var reads = new SqlNestedColumnReads(tables);
        if (statement is SelectStatement select)
        {
            reads.Visit(select, nested: false, ctes: [], outer: []);
        }

        return reads._reads.DistinctBy(static r => (r.Table.Identifier, r.Column.ColumnName));
    }

    private void Visit(SelectStatement select, bool nested, HashSet<string> ctes, List<Source> outer)
    {
        var known = new HashSet<string>(ctes, StringComparer.OrdinalIgnoreCase);
        foreach (var cte in select.With?.Ctes ?? [])
        {
            if (select.With!.IsRecursive)
            {
                known.Add(cte.Name.Value);
            }

            Visit(cte.Query, nested: true, known, outer);
            known.Add(cte.Name.Value);
        }

        Visit(select.Body, nested, known, outer);
    }

    private void Visit(QueryBody body, bool nested, HashSet<string> ctes, List<Source> outer)
    {
        switch (body)
        {
            case SetOperationQuery set:
                Visit(set.Left, nested, ctes, outer);
                Visit(set.Right, nested, ctes, outer);
                break;

            case TableQueryBody table when nested && !IsCte(table.TableName, ctes):
                _reads.AddRange(Resolve(table.TableName).SelectMany(static t => t.Columns.Select(c => (t, c))));
                break;

            case QuerySpecification block:
                var sources = new List<Source>();
                var derived = new List<SelectStatement>();
                Collect(block.From, ctes, sources, derived);

                // The blocks of the select list, and lateral ones, see the tables around them.
                List<Source> scope = [.. sources, .. outer];
                derived.ForEach(d => Visit(d, nested: true, ctes, scope));
                foreach (var item in block.Projections)
                {
                    if (item is WildcardSelectItem wildcard && nested)
                    {
                        _reads.AddRange(sources.Where(s => wildcard.Qualifier is null || s.IsNamed(wildcard.Qualifier)).SelectMany(static s => s.Table.Columns.Select(c => (s.Table, c))));
                    }
                    else if (item is ColumnSelectItem column)
                    {
                        Read(column.Expression, nested, ctes, scope);
                    }
                }

                break;
        }
    }

    private void Read(Expression expression, bool nested, HashSet<string> ctes, List<Source> scope)
    {
        var open = new Stack<SqlNode>([expression]);
        while (open.TryPop(out var node))
        {
            switch (node)
            {
                case SelectStatement subquery:
                    Visit(subquery, nested: true, ctes, scope);
                    break;

                case ColumnReference reference when nested:
                    _reads.AddRange(Resolve(reference.Name, scope));
                    break;

                case ColumnReference:
                    break;

                default:
                    foreach (var child in node.EnumerateChildren())
                    {
                        open.Push(child);
                    }

                    break;
            }
        }
    }

    private static IEnumerable<(TableMetadata Table, TableColumn Column)> Resolve(SqlQualifiedName name, List<Source> scope)
    {
        if (!name.IsSimple)
        {
            var qualifier = new SqlQualifiedName([.. name.Parts.SkipLast(1)]);
            var named = scope.Where(s => s.IsNamed(qualifier) && s.Table.GetColumn(name.SimpleName) is not null).Select(s => (s.Table, s.Table.GetColumn(name.SimpleName)!)).ToList();
            if (named.Count > 0)
            {
                return named;
            }
        }

        // A plain name, or one whose first part is no table of the scope (a field of a structured column, a column of a derived table).
        return scope.SelectMany(s => name.Parts.Select(p => s.Table.GetColumn(p.Value)).OfType<TableColumn>().Select(c => (s.Table, c)));
    }

    private void Collect(TableSource? from, HashSet<string> ctes, List<Source> sources, List<SelectStatement> derived)
    {
        switch (from)
        {
            case NamedTableSource named when !IsCte(named.Name, ctes):
                sources.AddRange(Resolve(named.Name).Select(t => new Source(named, t)));
                break;

            case JoinedTableSource joined:
                Collect(joined.Left, ctes, sources, derived);
                Collect(joined.Right, ctes, sources, derived);
                break;

            case SubqueryTableSource subquery:
                derived.Add(subquery.Subquery);
                break;

            case LateralTableSource lateral:
                derived.Add(lateral.Subquery);
                break;
        }
    }

    private static bool IsCte(SqlQualifiedName name, HashSet<string> ctes) => name.IsSimple && ctes.Contains(name.SimpleName);

    /// <summary>The table of that name; when the name is not among those of the statement, every table with the same last part.</summary>
    private IEnumerable<TableMetadata> Resolve(SqlQualifiedName name) =>
        _tables.TryGetValue(string.Join('.', name.Parts.Select(static p => p.Value)), out var table)
            ? [table]
            : _tables.Values.Where(t => string.Equals(t.Identifier.TableName, name.SimpleName, StringComparison.OrdinalIgnoreCase)).Distinct().ToList();

    private sealed record Source(NamedTableSource Name, TableMetadata Table)
    {
        public bool IsNamed(SqlQualifiedName qualifier) => Name.Alias is { } alias
            ? qualifier.IsSimple && string.Equals(alias.Value, qualifier.SimpleName, StringComparison.OrdinalIgnoreCase)
            : string.Equals(Name.Name.SimpleName, qualifier.SimpleName, StringComparison.OrdinalIgnoreCase);
    }
}
