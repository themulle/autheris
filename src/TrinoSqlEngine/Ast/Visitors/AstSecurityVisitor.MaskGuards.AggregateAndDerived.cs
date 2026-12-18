using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Antlr4.Runtime;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

namespace TrinoSqlEngine.Ast.Visitors;

public sealed partial class AstSecurityVisitor : SqlAstRewriter
{
    private static readonly FrozenSet<string> AggregateFunctionNames = TrinoSqlEngine.Analysis.SqlAggregateFunctions.Names;

    /// <summary>
    /// A masked column must not be an aggregate argument (including FILTER, ordered-aggregate ORDER BY, and window functions) or a
    /// grouping expression: the secured derived table would feed mask output into the aggregate (<c>AGGREGATION_ON_MASKED_COLUMN</c>).
    /// Subqueries are skipped here; their own query specification is visited with its own tables.
    /// </summary>
    private void EnsureNoMaskedColumnsInAggregatesAndGrouping(QuerySpecification node)
    {
        if (!_options.RejectMaskedColumnsInAggregates ||
            (node.From == null && _enclosingScopes.Count == 0 && !HasSubqueryInProjectionsOrGroupBy(node)))
        {
            return;
        }

        var tables = _specTables;
        var derived = _specDerived;
        if (tables.Count == 0 && derived.Count == 0 && _enclosingScopes.Count == 0 && !HasSubqueryInProjectionsOrGroupBy(node))
            return;

        if (node.GroupBy != null)
        {
            CheckAggregationScope(tables, derived, node.GroupBy);
            CheckGroupByBypassGuards(node, tables, derived);
        }

        // The loop below is live while CheckAggregationScope runs, and that call clears _maskGuardStack: this loop must keep its own stack.
        var stack = _projectionGuardStack ??= new Stack<SqlNode>(64);
        stack.Clear();
        PushAll(node.Projections, stack);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is FunctionCallExpression fn && (fn.Window != null || AggregateFunctionNames.Contains(fn.Name.SimpleName)))
            {
                CheckAggregationScope(tables, derived, fn);
                continue;
            }

            PushChildren(current, stack);
        }
    }

    private void CheckGroupByBypassGuards(
        QuerySpecification node,
        List<(string TableName, string? Alias)> tables,
        List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived)
    {
        var groupBy = node.GroupBy!;
        if (groupBy.IsAll)
        {
            for (int i = 0; i < node.Projections.Count; i++)
            {
                switch (node.Projections[i])
                {
                    case WildcardSelectItem wc:
                        var wcBuilder = ImmutableArray.CreateBuilder<OutputMaskColumn>();
                        bool matchedAny = false;
                        bool hasUnknownWidth = false;
                        bool hasUnknownWidthMasked = false;
                        var outerTables = _enclosingScopes.Count > 0 ? _enclosingScopes.Peek().Tables : null;
                        var outerDerived = _enclosingScopes.Count > 0 ? _enclosingScopes.Peek().Derived : null;
                        if (node.From != null)
                        {
                            ExpandWildcardShape(
                                node.From,
                                wc.Qualifier,
                                tables,
                                derived,
                                outerTables,
                                outerDerived,
                                wcBuilder,
                                ref matchedAny,
                                ref hasUnknownWidth,
                                ref hasUnknownWidthMasked);
                        }

                        if (hasUnknownWidthMasked ||
                            wcBuilder.Any(static c => c.IsMasked) ||
                            (!matchedAny && MayHaveAnyMaskInOuterContext(tables, derived)))
                        {
                            throw new MaskedAggregationException();
                        }
                        break;

                    case ColumnSelectItem csi:
                        CheckNonAggregateExpressionsInScope(tables, derived, csi.Expression);
                        break;

                    default:
                        throw new MaskedAggregationException();
                }
            }

            return;
        }

        Dictionary<string, List<Expression>>? aliasMap = null;
        int firstWildcardIndex = int.MaxValue;
        for (int i = 0; i < node.Projections.Count; i++)
        {
            switch (node.Projections[i])
            {
                case WildcardSelectItem when firstWildcardIndex == int.MaxValue:
                    firstWildcardIndex = i;
                    break;
                case ColumnSelectItem { Alias: { } alias } csi:
                    aliasMap ??= new Dictionary<string, List<Expression>>(StringComparer.OrdinalIgnoreCase);
                    if (!aliasMap.TryGetValue(alias.Value, out var list))
                    {
                        list = [];
                        aliasMap[alias.Value] = list;
                    }
                    list.Add(csi.Expression);
                    break;
            }
        }

        OutputMaskShape? bodyShape = null;

        void CheckGroupingExpression(Expression groupingExpr)
        {
            if (TryGetPositiveOrdinal(groupingExpr, out int ordinal))
            {
                if (ordinal - 1 < firstWildcardIndex &&
                    ordinal <= node.Projections.Count &&
                    node.Projections[ordinal - 1] is ColumnSelectItem targetCol)
                {
                    CheckAggregationScope(tables, derived, targetCol.Expression);
                }
                else
                {
                    bodyShape ??= ComputeBodyOutputMaskShape(node);
                    bool isMaskedOrdinal = ordinal <= bodyShape.Columns.Length
                        ? bodyShape.Columns[ordinal - 1].IsMasked
                        : bodyShape.HasUnknownWidth && bodyShape.HasUnknownWidthMasked;
                    if (isMaskedOrdinal)
                    {
                        throw new MaskedAggregationException();
                    }
                }
            }

            if (aliasMap is { Count: > 0 })
            {
                var exprStack = new Stack<SqlNode>();
                exprStack.Push(groupingExpr);
                while (exprStack.Count > 0)
                {
                    var current = exprStack.Pop();
                    if (current is SelectStatement) continue;
                    if (current is ColumnReference { Name.Parts.Count: 1 } colRef &&
                        aliasMap.TryGetValue(colRef.Name.SimpleName, out var aliasedExprs))
                    {
                        for (int i = 0; i < aliasedExprs.Count; i++)
                        {
                            CheckAggregationScope(tables, derived, aliasedExprs[i]);
                        }
                    }

                    PushChildren(current, exprStack);
                }
            }
        }

        for (int i = 0; i < groupBy.GroupingExpressions.Count; i++)
        {
            CheckGroupingExpression(groupBy.GroupingExpressions[i]);
        }

        if (groupBy.AdvancedElements != null)
        {
            for (int i = 0; i < groupBy.AdvancedElements.Count; i++)
            {
                var sets = groupBy.AdvancedElements[i].Sets;
                for (int s = 0; s < sets.Count; s++)
                {
                    for (int e = 0; e < sets[s].Count; e++)
                    {
                        CheckGroupingExpression(sets[s][e]);
                    }
                }
            }
        }
    }

    private void CheckNonAggregateExpressionsInScope(
        List<(string TableName, string? Alias)> tables,
        List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived,
        SqlNode root)
    {
        if (!ContainsAggregateOrWindow(root))
        {
            CheckAggregationScope(tables, derived, root);
            return;
        }

        var stack = new Stack<SqlNode>();
        PushChildren(root, stack);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is FunctionCallExpression fn && (fn.Window != null || AggregateFunctionNames.Contains(fn.Name.SimpleName)))
            {
                continue;
            }

            if (!ContainsAggregateOrWindow(current))
            {
                CheckAggregationScope(tables, derived, current);
                continue;
            }

            PushChildren(current, stack);
        }
    }

    private static bool ContainsAggregateOrWindow(SqlNode root)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is FunctionCallExpression fn && (fn.Window != null || AggregateFunctionNames.Contains(fn.Name.SimpleName)))
            {
                return true;
            }

            PushChildren(current, stack);
        }

        return false;
    }

    private void CheckAggregationScope(
        List<(string TableName, string? Alias)> tables,
        List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived,
        SqlNode scope)
    {
        try
        {
            foreach (var (tbl, alias) in tables)
            {
                CheckNoMaskedColumnReferences(tbl, alias, scope, "an aggregate or GROUP BY");
            }

            CheckNoDerivedMaskedColumnReferencesCore(derived, scope, "an aggregate or GROUP BY", tables);
            CheckNoEnclosingMaskedColumnReferences(tables, derived, scope, "an aggregate or GROUP BY");
            CheckNoMaskedSubqueryOutputReferences(scope, tables, derived, "an aggregate or GROUP BY");
        }
        catch (SecurityException ex) when (ex is not MaskedAggregationException)
        {
            throw new MaskedAggregationException();
        }
    }

    /// <summary>
    /// SR-L-24: a bare whole-row reference in a SELECT projection (<c>SELECT t FROM t</c>, <c>to_json(t)</c>) of a table with masked
    /// columns is rejected. The projection rewrite already makes the row the masked one; this is the explicit second line of defence.
    /// </summary>
    private void EnsureNoWholeRowReferencesInProjections(QuerySpecification node)
    {
        if (!_options.RejectWholeRowReferencesInSelect || node.From == null)
            return;

        var tables = _specTables;
        if (tables.Count == 0)
            return;

        // Shares _projectionGuardStack with the aggregate guard: the two never nest (this loop calls no method that touches a stack).
        var stack = _projectionGuardStack ??= new Stack<SqlNode>(64);
        stack.Clear();
        PushAll(node.Projections, stack);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is ColumnReference { Name.Parts.Count: 1 } reference)
            {
                string name = reference.Name.SimpleName;
                foreach (var (tbl, alias) in tables)
                {
                    if (!IsWholeRowName(name, tbl, alias) || !HasMaskingForTable(tbl))
                        continue;

                    var columns = CachedColumns(tbl);
                    if (columns != null && columns.Any(c => c.Equals(name, StringComparison.OrdinalIgnoreCase)))
                        continue; // a real column that merely shares the table's name

                    throw new WholeRowReferenceException("A whole-row reference in a SELECT list is forbidden because the table contains masked columns.");
                }

                continue;
            }

            PushChildren(current, stack);
        }
    }

    private static bool IsWholeRowName(string name, string normalizedTableName, string? alias) =>
        name.Equals(normalizedTableName, StringComparison.OrdinalIgnoreCase) ||
        name.Equals(SqlIdentifierHelper.GetSimpleName(normalizedTableName), StringComparison.OrdinalIgnoreCase) ||
        (!string.IsNullOrEmpty(alias) && name.Equals(alias, StringComparison.OrdinalIgnoreCase));

    private static void CollectTableSources(QueryBody? body, List<(string TableName, string? Alias)> tables)
    {
        if (body == null) return;
        switch (body)
        {
            case QuerySpecification qs:
                CollectTableSources(qs.From, tables);
                break;
            case SetOperationQuery so:
                CollectTableSources(so.Left, tables);
                CollectTableSources(so.Right, tables);
                break;
            case TableQueryBody tq:
                tables.Add((tq.TableName.NormalizedName, null));
                break;
        }
    }

    private static void CollectTableSources(TableSource? from, List<(string TableName, string? Alias)> tables)
    {
        if (from == null) return;
        switch (from)
        {
            case NamedTableSource named:
                tables.Add((named.Name.NormalizedName, named.Alias?.Value));
                break;
            case JoinedTableSource joined:
                CollectTableSources(joined.Left, tables);
                CollectTableSources(joined.Right, tables);
                break;
            case LateralTableSource lateral:
                CollectTableSources(lateral.Subquery.Body, tables);
                break;
        }
    }

    private void CollectDerivedMaskedSources(QueryBody? body, List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived)
    {
        if (body == null) return;
        switch (body)
        {
            case QuerySpecification qs:
                CollectDerivedMaskedSources(qs.From, derived);
                break;
            case SetOperationQuery so:
                CollectDerivedMaskedSources(so.Left, derived);
                CollectDerivedMaskedSources(so.Right, derived);
                break;
            case TableQueryBody tq:
                if (IsCte(tq.TableName))
                {
                    string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(tq.TableName.Parts[0]);
                    if (_cteMaskedColumns.Peek().TryGetValue(cteKey, out var cols) && cols.Count > 0)
                    {
                        derived.Add((tq.TableName.NormalizedName, null, cols));
                    }
                }
                break;
        }
    }

    private void CollectDerivedMaskedSources(TableSource? from, List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived)
    {
        if (from == null) return;
        List<(string TableName, string? Alias)>? tables = null;
        if (ContainsLateral(from))
        {
            tables = new List<(string TableName, string? Alias)>();
            CollectTableSources(from, tables);
        }

        CollectDerivedMaskedSourcesWithTables(from, derived, tables);
    }

    private static bool ContainsLateral(TableSource? from) => from switch
    {
        LateralTableSource => true,
        JoinedTableSource j => ContainsLateral(j.Left) || ContainsLateral(j.Right),
        _ => false
    };

    private void CollectDerivedMaskedSourcesWithTables(
        TableSource? from,
        List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived,
        IReadOnlyList<(string TableName, string? Alias)>? tables)
    {
        if (from == null) return;
        switch (from)
        {
            case NamedTableSource named when IsCte(named.Name):
            {
                string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(named.Name.Parts[0]);
                if (_cteMaskedColumns.Peek().TryGetValue(cteKey, out var cols) && cols.Count > 0)
                {
                    derived.Add((named.Name.NormalizedName, named.Alias?.Value, cols));
                }
                break;
            }
            case JoinedTableSource joined:
                CollectDerivedMaskedSourcesWithTables(joined.Left, derived, tables);
                CollectDerivedMaskedSourcesWithTables(joined.Right, derived, tables);
                break;
            case SubqueryTableSource subquery:
            {
                var cols = ToMaskedColumnSet(ComputeOutputMaskShape(subquery.Subquery, subquery.ColumnAliases, isCte: false));
                if (cols.Count > 0)
                {
                    string alias = subquery.Alias?.Value ?? "<subquery>";
                    derived.Add((alias, subquery.Alias?.Value, cols));
                }
                break;
            }
            case LateralTableSource lateral:
            {
                var cols = ToMaskedColumnSet(ComputeLateralOutputMaskShape(lateral, tables, derived));
                if (cols.Count > 0)
                {
                    string alias = lateral.Alias?.Value ?? "<lateral>";
                    derived.Add((alias, lateral.Alias?.Value, cols));
                }
                break;
            }
        }
    }

    private void CheckJoinConditions(TableSource? from, List<(string TableName, string? Alias)> tables)
    {
        if (from is JoinedTableSource j)
        {
            if (j.Type == JoinType.Natural &&
                (SourceExposesMaskedOrUnknownColumns(j.Left, tables) || SourceExposesMaskedOrUnknownColumns(j.Right, tables)))
            {
                throw new MaskedColumnPredicateException("NATURAL JOIN is not permitted when a joined source exposes masked or unresolved columns.");
            }

            if (j.Condition is OnJoinCondition on)
            {
                foreach (var (tbl, alias) in tables)
                {
                    EnsureNoMaskedColumnReferencesInPredicate(tbl, alias, on.Predicate, "JOIN condition");
                }
            }
            else if (j.Condition is UsingJoinCondition usingCond)
            {
                foreach (var (tbl, alias) in tables)
                {
                    EnsureNoMaskedColumnReferencesInPredicate(tbl, alias, usingCond, "JOIN condition");
                }
            }
            CheckJoinConditions(j.Left, tables);
            CheckJoinConditions(j.Right, tables);
        }
    }

    private bool SourceExposesMaskedOrUnknownColumns(TableSource? source, IReadOnlyList<(string TableName, string? Alias)> tables)
    {
        if (source == null) return true;
        switch (source)
        {
            case NamedTableSource named:
                if (IsCte(named.Name))
                {
                    string cteKey = SqlIdentifierHelper.FoldIdentifierForScope(named.Name.Parts[0]);
                    if (_cteOutputShapes.Peek().TryGetValue(cteKey, out var cteShape))
                        return cteShape.HasUnknownWidth || cteShape.AnyMasked;
                    return true;
                }

                string normalized = named.Name.NormalizedName;
                if (HasMaskingForTable(normalized)) return true;
                var cols = ColumnsOf(normalized);
                if (cols == null || cols.Count == 0) return true;
                for (int i = 0; i < cols.Count; i++)
                {
                    if (_options.MaskedColumns.HasMask(normalized, cols[i])) return true;
                }
                return false;

            case SubqueryTableSource subquery:
            {
                var shape = ComputeOutputMaskShape(subquery.Subquery, subquery.ColumnAliases, isCte: false);
                return shape.HasUnknownWidth || shape.AnyMasked;
            }

            case LateralTableSource lateral:
            {
                var shape = ComputeLateralOutputMaskShape(lateral, tables, _specDerived);
                return shape.HasUnknownWidth || shape.AnyMasked;
            }

            case JoinedTableSource joined:
                return SourceExposesMaskedOrUnknownColumns(joined.Left, tables) ||
                       SourceExposesMaskedOrUnknownColumns(joined.Right, tables);

            default:
                return true;
        }
    }

    private void CheckDerivedJoinConditions(
        TableSource? from,
        List<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> derived,
        IReadOnlyList<(string TableName, string? Alias)>? localTables = null)
    {
        if (derived.Count == 0) return;
        if (from is JoinedTableSource j)
        {
            if (j.Condition is OnJoinCondition on)
            {
                EnsureNoDerivedMaskedColumnReferencesInPredicate(derived, on.Predicate, "JOIN condition", localTables);
            }
            else if (j.Condition is UsingJoinCondition usingCond)
            {
                EnsureNoDerivedMaskedColumnReferencesInPredicate(derived, usingCond, "JOIN condition", localTables);
            }
            CheckDerivedJoinConditions(j.Left, derived, localTables);
            CheckDerivedJoinConditions(j.Right, derived, localTables);
        }
    }

    private void CheckEnclosingAndSubqueryJoinConditions(
        TableSource? from,
        IReadOnlyList<(string TableName, string? Alias)> localTables,
        IReadOnlyList<(string SourceName, string? Alias, HashSet<string> MaskedColumns)> localDerived)
    {
        if (from is JoinedTableSource j)
        {
            if (j.Condition is OnJoinCondition on)
            {
                CheckNoEnclosingMaskedColumnReferences(localTables, localDerived, on.Predicate, "JOIN condition");
                CheckNoMaskedSubqueryOutputReferences(on.Predicate, localTables, localDerived, "JOIN condition");
            }
            CheckEnclosingAndSubqueryJoinConditions(j.Left, localTables, localDerived);
            CheckEnclosingAndSubqueryJoinConditions(j.Right, localTables, localDerived);
        }
    }
}
