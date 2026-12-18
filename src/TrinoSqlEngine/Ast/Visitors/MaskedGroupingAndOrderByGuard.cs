namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Globalization;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Guard helpers preventing masked columns from being referenced indirectly via positional ordinals,
/// SELECT projection aliases, or GROUP BY ALL in GROUP BY / ORDER BY clauses.
/// </summary>
internal static class MaskedGroupingAndOrderByGuard
{
    public static void CheckOrderBy(
        OrderByClause orderBy,
        int knownColumnCount,
        Func<int, bool> isKnownColumnMasked,
        bool tailMasked,
        HashSet<string> maskedAliases,
        Stack<SqlNode> stack,
        Action<SqlNode, Stack<SqlNode>> pushChildren)
    {
        for (int i = 0; i < orderBy.Elements.Count; i++)
        {
            if (TryGetPositiveOrdinal(orderBy.Elements[i].Expression, out int ordinal))
            {
                bool isMaskedOrdinal = ordinal <= knownColumnCount
                    ? isKnownColumnMasked(ordinal - 1)
                    : tailMasked;
                if (isMaskedOrdinal)
                {
                    throw new MaskedColumnPredicateException($"Masked column at position {ordinal} must not be referenced in ORDER BY.");
                }
            }
        }

        if (maskedAliases.Count == 0) return;

        stack.Clear();
        for (int i = 0; i < orderBy.Elements.Count; i++)
        {
            stack.Push(orderBy.Elements[i].Expression);
        }

        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is ColumnReference { Name.Parts.Count: 1 } colRef &&
                maskedAliases.Contains(colRef.Name.SimpleName))
            {
                throw new MaskedColumnPredicateException($"Masked column '{colRef.Name.SimpleName}' must not be referenced in ORDER BY.");
            }

            pushChildren(current, stack);
        }
    }

    public static void CheckGroupByBypassGuards(
        QuerySpecification node,
        Action<SqlNode> checkAggregationScope,
        Func<WildcardSelectItem, bool> wildcardMayContainMasked,
        Func<int, bool> isBodyOrdinalMasked,
        Func<string, bool> isAggregateFunctionName,
        Action<SqlNode, Stack<SqlNode>> pushChildren)
    {
        var groupBy = node.GroupBy!;
        if (groupBy.IsAll)
        {
            for (int i = 0; i < node.Projections.Count; i++)
            {
                switch (node.Projections[i])
                {
                    case WildcardSelectItem wc:
                        if (wildcardMayContainMasked(wc))
                        {
                            throw new MaskedAggregationException();
                        }
                        break;

                    case ColumnSelectItem csi:
                        CheckNonAggregateExpressionsInScope(csi.Expression, checkAggregationScope, isAggregateFunctionName, pushChildren);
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

        void CheckGroupingExpression(Expression groupingExpr)
        {
            if (TryGetPositiveOrdinal(groupingExpr, out int ordinal))
            {
                if (ordinal - 1 < firstWildcardIndex &&
                    ordinal <= node.Projections.Count &&
                    node.Projections[ordinal - 1] is ColumnSelectItem targetCol)
                {
                    checkAggregationScope(targetCol.Expression);
                }
                else if (isBodyOrdinalMasked(ordinal))
                {
                    throw new MaskedAggregationException();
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
                            checkAggregationScope(aliasedExprs[i]);
                        }
                    }

                    pushChildren(current, exprStack);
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

    public static bool TryGetPositiveOrdinal(Expression expr, out int ordinal)
    {
        while (expr is ParenthesizedExpression paren)
        {
            expr = paren.Expression;
        }

        if (expr is LiteralExpression { Type: LiteralType.Integer, Value: { } value })
        {
            try
            {
                long raw = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                if (raw is >= 1 and <= int.MaxValue)
                {
                    ordinal = (int)raw;
                    return true;
                }
            }
            catch (OverflowException)
            {
            }
            catch (InvalidCastException)
            {
            }
        }

        ordinal = 0;
        return false;
    }

    private static void CheckNonAggregateExpressionsInScope(
        SqlNode root,
        Action<SqlNode> checkAggregationScope,
        Func<string, bool> isAggregateFunctionName,
        Action<SqlNode, Stack<SqlNode>> pushChildren)
    {
        if (!ContainsAggregateOrWindow(root, isAggregateFunctionName, pushChildren))
        {
            checkAggregationScope(root);
            return;
        }

        var stack = new Stack<SqlNode>();
        pushChildren(root, stack);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is FunctionCallExpression fn && (fn.Window != null || isAggregateFunctionName(fn.Name.SimpleName)))
            {
                continue;
            }

            if (!ContainsAggregateOrWindow(current, isAggregateFunctionName, pushChildren))
            {
                checkAggregationScope(current);
                continue;
            }

            pushChildren(current, stack);
        }
    }

    private static bool ContainsAggregateOrWindow(
        SqlNode root,
        Func<string, bool> isAggregateFunctionName,
        Action<SqlNode, Stack<SqlNode>> pushChildren)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if (current is SelectStatement) continue;
            if (current is FunctionCallExpression fn && (fn.Window != null || isAggregateFunctionName(fn.Name.SimpleName)))
            {
                return true;
            }

            pushChildren(current, stack);
        }

        return false;
    }
}
