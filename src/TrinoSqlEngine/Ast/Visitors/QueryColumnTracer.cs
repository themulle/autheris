namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

/// <summary>
/// Follows a column through tables, CTEs, derived tables, wildcards and set operations and derives one fact about it (its type, its origin)
/// from the statement text and the catalog only. A derived class says what a catalog column, an expression and two combined branches mean; the
/// default of <typeparamref name="T"/> means "not known".
/// </summary>
internal abstract class QueryColumnTracer<T>(ITableCatalog catalog, TargetSqlDialect dialect) where T : struct, IEquatable<T>
{
    protected TargetSqlDialect Dialect { get; } = dialect;

    protected abstract T FromCatalog(TableCatalogEntry table, CatalogColumn column);

    protected abstract T Derive(Expression expression, QueryBlockScope<T> scope);

    /// <summary>The fact of a value that comes from either of two branches (a set operation, the rows of VALUES).</summary>
    protected abstract T Common(T left, T right);

    /// <summary>
    /// Whether the anchor member may answer for a WITH RECURSIVE definition. False when the fact must hold for the recursive member too.
    /// </summary>
    protected virtual bool TracesRecursiveDefinitions => true;

    private readonly record struct OutputKey(SelectStatement Query, CteScope? Ctes, QueryBlockScope<T>? Parent);

    // One definition is analysed once per scope, however many blocks read it, so the work stays linear in the statement.
    private readonly Dictionary<OutputKey, TracedColumn<T>[]?> _outputs = new(new ReferenceComparer());

    public QueryBlockScope<T> ScopeOf(TableSource? from, CteScope? ctes, QueryBlockScope<T>? parent = null)
    {
        var scope = new QueryBlockScope<T>(parent);
        if (from is not null) AddSources(from, ctes, scope);
        return scope;
    }

    private void AddSources(TableSource source, CteScope? ctes, QueryBlockScope<T> scope)
    {
        ExecutionStackGuard.Ensure();
        switch (source)
        {
            case NamedTableSource named:
                var columns = NamedColumns(named.Name, ctes, out var table);
                scope.Sources.Add(new TracedSource<T>(named.Alias?.Value ?? named.Name.SimpleName, named.Alias is null ? table : null, columns));
                break;
            case JoinedTableSource join:
                AddSources(join.Left, ctes, scope);
                AddSources(join.Right, ctes, scope);
                break;
            case SubqueryTableSource sub:
                scope.Sources.Add(new TracedSource<T>(sub.Alias.Value, null, Renamed(OutputsOf(sub.Subquery, ctes, scope.Parent), sub.ColumnAliases)));
                break;
            case LateralTableSource lateral:
                scope.Sources.Add(new TracedSource<T>(lateral.Alias.Value, null, Renamed(OutputsOf(lateral.Subquery, ctes, scope), lateral.ColumnAliases)));
                break;
            default:
                scope.Sources.Add(new TracedSource<T>(string.Empty, null, null));
                break;
        }
    }

    private TracedColumn<T>[]? NamedColumns(SqlQualifiedName name, CteScope? ctes, out TableCatalogEntry? table)
    {
        table = null;
        if (CteScope.Find(ctes, name) is { } cte)
        {
            if (cte.IsRecursive && !TracesRecursiveDefinitions) return null;
            var query = cte.Definition.Query;
            if (cte.IsRecursive && query.Body is SetOperationQuery members)
            {
                // The anchor member decides names and types; it cannot see the CTE itself.
                QueryBody anchor = members;
                while (anchor is SetOperationQuery set) anchor = set.Left;
                query = _anchors.GetValue(query, q => q with { Body = anchor, OrderBy = null, Pagination = null });
            }

            return Renamed(OutputsOf(query, cte.Outer, parent: null), cte.Definition.ColumnAliases);
        }

        table = catalog.Resolve(name);
        if (table is not { } entry) return null;
        return entry.Columns.Select(c => new TracedColumn<T>(c.Name, () => FromCatalog(entry, c))).ToArray();
    }

    // The rewritten anchor statement of a recursive CTE, one per definition, so the memo below finds it again.
    private readonly ConditionalWeakTable<SelectStatement, SelectStatement> _anchors = new();

    private static TracedColumn<T>[]? Renamed(TracedColumn<T>[]? columns, IReadOnlyList<SqlIdentifier>? aliases)
    {
        if (columns is null || aliases is not { Count: > 0 }) return columns;
        if (aliases.Count != columns.Length) return null;
        var renamed = new TracedColumn<T>[columns.Length];
        for (int i = 0; i < renamed.Length; i++) renamed[i] = columns[i].Renamed(aliases[i].Value);
        return renamed;
    }

    private TracedColumn<T>[]? OutputsOf(SelectStatement query, CteScope? ctes, QueryBlockScope<T>? parent)
    {
        ExecutionStackGuard.Ensure();
        var key = new OutputKey(query, ctes, parent);
        if (_outputs.TryGetValue(key, out var known)) return known;

        var inner = ctes;
        foreach (var cte in query.With?.Ctes ?? [])
        {
            inner = new CteScope(SqlIdentifierHelper.FoldIdentifierForScope(cte.Name), cte, query.With!.IsRecursive, inner);
        }

        return _outputs[key] = OutputsOf(query.Body, inner, parent);
    }

    private TracedColumn<T>[]? OutputsOf(QueryBody body, CteScope? ctes, QueryBlockScope<T>? parent)
    {
        ExecutionStackGuard.Ensure();
        switch (body)
        {
            case QuerySpecification spec:
                return OutputsOf(spec, ScopeOf(spec.From, ctes, parent));
            case SetOperationQuery set:
                var left = OutputsOf(set.Left, ctes, parent);
                var right = OutputsOf(set.Right, ctes, parent);
                if (left is null || right is null || left.Length != right.Length) return null;
                return left.Select((column, i) => new TracedColumn<T>(column.Name, () => Common(column.Fact, right[i].Fact))).ToArray();
            case ValuesQueryBody { Rows: { Count: > 0 } rows } when rows.All(r => r.Elements.Count == rows[0].Elements.Count):
                var empty = new QueryBlockScope<T>(parent);
                return Enumerable.Range(0, rows[0].Elements.Count)
                    .Select(i => new TracedColumn<T>(null, () => rows.Select(r => Derive(r.Elements[i], empty)).Aggregate(Common)))
                    .ToArray();
            case TableQueryBody table:
                return NamedColumns(table.TableName, ctes, out _);
            default:
                return null;
        }
    }

    private TracedColumn<T>[]? OutputsOf(QuerySpecification spec, QueryBlockScope<T> scope)
    {
        var columns = new List<TracedColumn<T>>(spec.Projections.Count);
        foreach (var item in spec.Projections)
        {
            switch (item)
            {
                case WildcardSelectItem wildcard:
                    if (WildcardColumns(wildcard, scope) is not { } expanded) return null;
                    OutputShapeKey.EnsureWidth((long)columns.Count + expanded.Count, Dialect);
                    columns.AddRange(expanded);
                    break;
                case ColumnSelectItem column:
                    string? name = column.Alias?.Value ?? (column.Expression as ColumnReference)?.Name.SimpleName;
                    columns.Add(new TracedColumn<T>(name, () => Derive(column.Expression, scope)));
                    break;
                default:
                    return null;
            }
        }

        return [.. columns];
    }

    /// <summary>The columns a wildcard stands for, or null when they are not known.</summary>
    public static List<TracedColumn<T>>? WildcardColumns(WildcardSelectItem wildcard, QueryBlockScope<T> scope)
    {
        var columns = new List<TracedColumn<T>>();
        bool matched = false;
        foreach (var source in scope.Sources)
        {
            if (wildcard.Qualifier is { } qualifier && !string.Equals(qualifier.SimpleName, source.Name, StringComparison.OrdinalIgnoreCase)) continue;
            if (source.Columns is null) return null;
            matched = true;
            columns.AddRange(source.Columns);
        }

        return matched ? columns : null;
    }

    private sealed class ReferenceComparer : IEqualityComparer<OutputKey>
    {
        public bool Equals(OutputKey x, OutputKey y) =>
            ReferenceEquals(x.Query, y.Query) && ReferenceEquals(x.Ctes, y.Ctes) && ReferenceEquals(x.Parent, y.Parent);

        public int GetHashCode(OutputKey key) => HashCode.Combine(
            RuntimeHelpers.GetHashCode(key.Query),
            key.Ctes is null ? 0 : RuntimeHelpers.GetHashCode(key.Ctes),
            key.Parent is null ? 0 : RuntimeHelpers.GetHashCode(key.Parent));
    }
}
