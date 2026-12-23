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
    private readonly Dictionary<int, ColumnSelectItem> _accepted = [];
    private MaskedAggregateCteScope? _ctes;
    private OrderByClause? _orderBy;
    private int _recursiveDefinitions;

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
    /// Accepts projection item <paramref name="index"/> of <paramref name="block"/> for replacement, or throws the refusal the default mode
    /// gives. <paramref name="checkScope"/> is the aggregate guard of the visitor: it throws for a node that reads a masked column.
    /// </summary>
    public void Accept(QuerySpecification block, int index, Action<SqlNode> checkScope)
    {
        bool readsMasked(SqlNode node)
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

        if (block.From is null || block.GroupBy is { IsAll: true } || _recursiveDefinitions > 0 || ReadsMetricView(block.From) ||
            block.Projections[index] is not ColumnSelectItem item)
        {
            throw new MaskedAggregationException();
        }

        var scope = _types.ScopeOf(block.From, _ctes);
        if (!IsReplaceable(item.Expression, scope, readsMasked, out bool aggregatesTheBlock) ||
            (item.Alias ?? GeneratedAlias(block, index, scope)) is not { } alias ||
            IsUsedElsewhere(alias.Value, block, index, scope, readsMasked))
        {
            throw new MaskedAggregationException();
        }

        if (!_types.TryDerive(item.Expression, scope, out var type))
        {
            throw new MaskedAggregationException(MaskedAggregationException.UnknownTypeHint);
        }

        bool keepsSingleRow = aggregatesTheBlock && !IsGrouped(block);
        _accepted[index] = new ColumnSelectItem(new MaskedAggregateNullExpression(type.ToTypeName(), keepsSingleRow), alias);
    }

    /// <summary>The block with the accepted items replaced; the same instance when there is none.</summary>
    public QuerySpecification Apply(QuerySpecification block)
    {
        if (_accepted.Count == 0) return block;
        var projections = block.Projections.Select((item, i) => _accepted.TryGetValue(i, out var replaced) ? replaced : item).ToArray();
        _accepted.Clear();
        return CompilerHooks.IsDisabled(SecurityControl.MaskedAggregateReplacement) ? block : block with { Projections = projections };
    }

    /// <summary>
    /// True when an aggregate or window call of the item reads a masked column in its arguments, no FILTER, ordered-aggregate ORDER BY or OVER
    /// clause reads one, every column names a column of the block's own sources, and there is no nested subquery.
    /// </summary>
    private static bool IsReplaceable(Expression item, MaskedAggregateScope scope, Func<SqlNode, bool> readsMasked, out bool aggregatesTheBlock)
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
                    if (scope.Resolve(column) is null) return false;
                    continue;
                case FunctionCallExpression call:
                    if ((call.IsStar && !Is(call, "count")) || ClausesOf(call).Any(readsMasked)) return false;
                    bool isAggregate = SqlAggregateFunctions.Names.Contains(call.Name.SimpleName);
                    // COUNT_BIG is an aggregate the shared list does not have; it decides the row count like any other.
                    aggregatesTheBlock |= call.Window is null && (isAggregate || Is(call, "count_big"));
                    readsMaskedArgument |= (isAggregate || call.Window is not null) && call.Arguments.Any(readsMasked);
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
    /// <c>_col{position}</c>, the name the gateway gives a result column without one; a suffix keeps it unique. Null when the position is not
    /// known (a wildcard over an unknown source before the item).
    /// </summary>
    private static SqlIdentifier? GeneratedAlias(QuerySpecification block, int index, MaskedAggregateScope scope)
    {
        int position = 0;
        var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < block.Projections.Count; i++)
        {
            int width = 1;
            if (block.Projections[i] is WildcardSelectItem wildcard)
            {
                if (MaskedAggregateTypeDeriver.WildcardColumns(wildcard, scope) is not { } columns) return null;
                width = columns.Count;
                foreach (var column in columns)
                {
                    if (column.Name is not null) taken.Add(column.Name);
                }
            }
            else if (i != index && block.Projections[i] is ColumnSelectItem other)
            {
                if ((other.Alias?.Value ?? (other.Expression as ColumnReference)?.Name.SimpleName) is { } name) taken.Add(name);
            }

            if (i < index) position += width;
        }

        string baseName = "_col" + position.ToString(CultureInfo.InvariantCulture);
        string alias = baseName;
        for (int suffix = 1; taken.Contains(alias); suffix++) alias = baseName + "_" + suffix.ToString(CultureInfo.InvariantCulture);
        return new SqlIdentifier(alias, IsQuoted: true);
    }

    /// <summary>
    /// Some dialects let another clause of the block name a select item. Such a use would now read the NULL, so it is refused, unless the name is
    /// a clear column of the sources. FROM itself is evaluated before the select list; only its join conditions are looked at.
    /// </summary>
    private bool IsUsedElsewhere(string alias, QuerySpecification block, int index, MaskedAggregateScope scope, Func<SqlNode, bool> readsMasked)
    {
        var stack = new Stack<SqlNode>();
        if (block.Where is not null) stack.Push(block.Where);
        if (block.GroupBy is not null) stack.Push(block.GroupBy);
        if (block.Having is not null) stack.Push(block.Having);
        if (_orderBy is not null) stack.Push(_orderBy);
        PushJoinConditions(block.From, stack);
        for (int i = 0; i < block.Projections.Count; i++)
        {
            if (i != index) stack.Push(block.Projections[i]);
        }

        while (stack.Count > 0)
        {
            ExecutionStackGuard.Ensure();
            var node = stack.Pop();
            switch (node)
            {
                case ColumnReference column when Names(column, alias):
                    if (column.Name.IsSimple ? !IsClearColumn(column) : scope.Resolve(column) is null && !scope.HasSource(alias)) return true;
                    continue;
                case UsingJoinCondition joined when joined.Columns.Any(c => c.Value.Equals(alias, StringComparison.OrdinalIgnoreCase)):
                    if (!IsClearColumn(new ColumnReference(new SqlQualifiedName([new SqlIdentifier(alias, true)])))) return true;
                    continue;
                case ColumnReference:
                    continue;
            }

            foreach (var child in node.EnumerateChildren()) stack.Push(child);
        }

        return false;

        bool IsClearColumn(ColumnReference column) => scope.Resolve(column) is not null && !readsMasked(column);
    }

    private static bool Names(ColumnReference column, string alias) =>
        column.Name.Parts[0].Value.Equals(alias, StringComparison.OrdinalIgnoreCase);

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
