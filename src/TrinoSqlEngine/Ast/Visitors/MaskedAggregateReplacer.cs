namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// Issue #2022: replaces a projection item over a masked aggregate by a typed NULL (<see cref="MaskedAggregateMode.Null"/>). The security visitor
/// runs all of its guards on the original block first and offers an item here only where it would refuse the statement for an aggregate
/// argument. The item is judged as a whole: it is replaced when every rule holds, otherwise the refusal stays. The visitor then continues on
/// the block with the replaced items, so nothing of an original item is ever secured, bound or emitted.
/// </summary>
internal sealed class MaskedAggregateReplacer(ITableCatalog catalog, TargetSqlDialect dialect)
{
    private readonly MaskedAggregateTypeDeriver _types = new(catalog, dialect);
    private Block? _block;
    private MaskedAggregateCteScope? _ctes;
    private OrderByClause? _orderBy;
    private int _recursiveDefinitions;

    /// <summary>The block whose items are being judged, with its sources and the items accepted so far.</summary>
    private sealed record Block(QuerySpecification Query, MaskedAggregateScope Scope, Func<SqlNode, bool> ReadsMasked)
    {
        public Dictionary<int, ColumnSelectItem> Accepted { get; } = [];
    }

    // ---- position in the statement ----

    /// <summary>Tracks the CTE definitions and the ORDER BY of the statement being visited until the result is disposed.</summary>
    public IDisposable EnterStatement(SelectStatement statement)
    {
        var (ctes, orderBy) = (_ctes, _orderBy);
        _orderBy = statement.OrderBy;
        return new Restore(() => (_ctes, _orderBy) = (ctes, orderBy));
    }

    /// <summary>Marks the visit of a CTE definition. No item is replaced inside a WITH RECURSIVE definition.</summary>
    public IDisposable? EnterCteDefinition(bool isRecursive)
    {
        if (!isRecursive) return null;
        _recursiveDefinitions++;
        return new Restore(() => _recursiveDefinitions--);
    }

    /// <summary>Makes a visited CTE (its original definition) visible to the rest of the statement.</summary>
    public void DefineCte(string key, CommonTableExpression definition, bool isRecursive) =>
        _ctes = new MaskedAggregateCteScope(key, definition, isRecursive, _ctes);

    // ---- replacement ----

    /// <summary>
    /// Accepts projection item <paramref name="index"/> of <paramref name="query"/> for replacement, or throws the refusal the default mode
    /// gives. <paramref name="checkScope"/> is the aggregate guard of the visitor: it throws for a node that reads a masked column.
    /// </summary>
    public void Accept(QuerySpecification query, int index, Action<SqlNode> checkScope)
    {
        if (query.From is null || query.GroupBy is { IsAll: true } || _recursiveDefinitions > 0 || ReadsMetricView(query.From) ||
            query.Projections[index] is not ColumnSelectItem item)
        {
            throw new MaskedAggregationException();
        }

        if (!ReferenceEquals(_block?.Query, query)) _block = new Block(query, _types.ScopeOf(query.From, _ctes), node => Refuses(checkScope, node));
        if (!IsReplaceable(item.Expression, _block!, out bool aggregatesTheBlock)) throw new MaskedAggregationException();
        if (!_types.TryDerive(item.Expression, _block!.Scope, out var type)) throw new MaskedAggregationException(MaskedAggregationException.UnknownTypeHint);

        bool keepsSingleRow = aggregatesTheBlock && !IsGrouped(query);
        _block.Accepted[index] = new ColumnSelectItem(new MaskedAggregateNullExpression(type.ToTypeName(), keepsSingleRow), item.Alias);
    }

    private static bool Refuses(Action<SqlNode> checkScope, SqlNode node)
    {
        try
        {
            checkScope(node);
            return false;
        }
        catch (MaskedAggregationException)
        {
            return true;
        }
    }

    /// <summary>
    /// Ends the judgement of <paramref name="query"/>: names the accepted items and refuses the statement when the name of one is used in what
    /// stays of the block. It runs on the final set of items, so an accepted item may use the name of another one.
    /// </summary>
    public void Complete(QuerySpecification query)
    {
        if (_block is not { } block || !ReferenceEquals(block.Query, query)) return;
        NameItems(block);
        if (IsAnyNameUsed(block)) throw new MaskedAggregationException();
    }

    /// <summary>The block with the accepted items replaced; the same instance when there is none.</summary>
    public QuerySpecification Apply(QuerySpecification query)
    {
        if (_block is not { } block || !ReferenceEquals(block.Query, query)) return query;
        _block = null;
        if (CompilerHooks.IsDisabled(SecurityControl.MaskedAggregateReplacement)) return query;
        return query with { Projections = query.Projections.Select((item, i) => block.Accepted.TryGetValue(i, out var replaced) ? replaced : item).ToArray() };
    }

    /// <summary>
    /// True when an aggregate or window call of the item reads a masked column in its arguments, no FILTER, ordered-aggregate ORDER BY or OVER
    /// clause reads one, every column names a column of the block's own sources, and there is no nested subquery.
    /// </summary>
    private static bool IsReplaceable(Expression item, Block block, out bool aggregatesTheBlock)
    {
        aggregatesTheBlock = false;
        bool readsMaskedArgument = false;
        var stack = new Stack<SqlNode>();
        stack.Push(item);
        while (stack.Count > 0)
        {
            ExecutionStackGuard.Ensure();
            var node = stack.Pop();
            switch (node)
            {
                case SelectStatement or JsonArrayAggExpression or SelectItem:
                    return false;
                case ColumnReference column:
                    if (block.Scope.Resolve(column) is null) return false;
                    continue;
                case FunctionCallExpression call:
                    if ((call.IsStar && !Is(call, "count") && !Is(call, "count_big")) || ClausesOf(call).Any(block.ReadsMasked)) return false;
                    bool isAggregate = SqlAggregateFunctions.Names.Contains(call.Name.SimpleName);
                    aggregatesTheBlock |= call.Window is null && isAggregate;
                    readsMaskedArgument |= (isAggregate || call.Window is not null) && call.Arguments.Any(block.ReadsMasked);
                    break;
            }

            foreach (var child in node.EnumerateChildren()) stack.Push(child);
        }

        return readsMaskedArgument;
    }

    private static bool Is(FunctionCallExpression call, string name) => call.Name.SimpleName.Equals(name, StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<SqlNode> ClausesOf(FunctionCallExpression call)
    {
        if (call.Filter is not null) yield return call.Filter;
        if (call.OrderWithin is not null) yield return call.OrderWithin;
        foreach (var partition in call.Window?.PartitionBy ?? []) yield return partition;
        if (call.Window?.OrderBy is { } order) yield return order;
    }

    /// <summary>Whether a GROUP BY is emitted. <c>GROUP BY ()</c> is not: it means the implicit group.</summary>
    private static bool IsGrouped(QuerySpecification block) =>
        block.GroupBy is { } groupBy && (groupBy.GroupingExpressions.Count > 0 || groupBy.AdvancedElements is { Count: > 0 });

    private bool ReadsMetricView(TableSource source) => source switch
    {
        JoinedTableSource join => ReadsMetricView(join.Left) || ReadsMetricView(join.Right),
        NamedTableSource named => MaskedAggregateCteScope.Find(_ctes, named.Name) is null && catalog.Resolve(named.Name) is { IsMetricView: true },
        _ => false
    };

    // ---- alias ----

    /// <summary>
    /// Gives an accepted item without an alias the name the gateway gives such a result column, <c>_col{position}</c>; a suffix keeps it unique.
    /// The statement is refused when the position is not known (a wildcard over an unknown source before the item).
    /// </summary>
    private static void NameItems(Block block)
    {
        if (block.Accepted.Values.All(static item => item.Alias is not null)) return;

        var projections = block.Query.Projections;
        var positions = new int[projections.Count];
        var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int position = 0;
        for (int i = 0; i < projections.Count; i++)
        {
            positions[i] = position;
            if (projections[i] is WildcardSelectItem wildcard)
            {
                var columns = MaskedAggregateTypeDeriver.WildcardColumns(wildcard, block.Scope) ?? throw new MaskedAggregationException();
                position += columns.Count;
                foreach (var column in columns)
                {
                    if (column.Name is not null) taken.Add(column.Name);
                }

                continue;
            }

            position++;
            if (projections[i] is ColumnSelectItem item && (item.Alias?.Value ?? (item.Expression as ColumnReference)?.Name.SimpleName) is { } name) taken.Add(name);
        }

        foreach (var (index, item) in block.Accepted.Where(static a => a.Value.Alias is null).ToList())
        {
            string baseName = "_col" + positions[index].ToString(CultureInfo.InvariantCulture);
            string alias = baseName;
            for (int suffix = 1; !taken.Add(alias); suffix++) alias = baseName + "_" + suffix.ToString(CultureInfo.InvariantCulture);
            block.Accepted[index] = item with { Alias = new SqlIdentifier(alias, IsQuoted: true) };
        }
    }

    /// <summary>
    /// Some dialects let another clause of the block name a select item. Such a use would now read the NULL, so it is refused, unless the name is
    /// a clear column of the sources. Items that are replaced as well do not count: nothing of them stays. FROM itself is evaluated before the
    /// select list; only its join conditions are looked at.
    /// </summary>
    private bool IsAnyNameUsed(Block block)
    {
        var names = block.Accepted.Values.Select(static item => item.Alias!.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var query = block.Query;
        var stack = new Stack<SqlNode>();
        if (query.Where is not null) stack.Push(query.Where);
        if (query.GroupBy is not null) stack.Push(query.GroupBy);
        if (query.Having is not null) stack.Push(query.Having);
        if (_orderBy is not null) stack.Push(_orderBy);
        PushJoinConditions(query.From, stack);
        for (int i = 0; i < query.Projections.Count; i++)
        {
            if (!block.Accepted.ContainsKey(i)) stack.Push(query.Projections[i]);
        }

        while (stack.Count > 0)
        {
            ExecutionStackGuard.Ensure();
            var node = stack.Pop();
            switch (node)
            {
                case ColumnReference column:
                    string first = column.Name.Parts[0].Value;
                    if (names.Contains(first) &&
                        (column.Name.IsSimple ? !IsClearColumn(column) : block.Scope.Resolve(column) is null && !block.Scope.HasSource(first)))
                    {
                        return true;
                    }

                    continue;
                case UsingJoinCondition joined:
                    if (joined.Columns.Any(c => names.Contains(c.Value) && !IsClearColumn(new ColumnReference(new SqlQualifiedName([c]))))) return true;
                    continue;
            }

            foreach (var child in node.EnumerateChildren()) stack.Push(child);
        }

        return false;

        bool IsClearColumn(ColumnReference column) => block.Scope.Resolve(column) is not null && !block.ReadsMasked(column);
    }

    private static void PushJoinConditions(TableSource? source, Stack<SqlNode> stack)
    {
        while (source is JoinedTableSource join)
        {
            if (join.Condition is not null) stack.Push(join.Condition);
            PushJoinConditions(join.Right, stack);
            source = join.Left;
        }
    }

    private sealed class Restore(Action restore) : IDisposable
    {
        public void Dispose() => restore();
    }
}
