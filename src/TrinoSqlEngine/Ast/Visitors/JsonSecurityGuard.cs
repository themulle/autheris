namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Nodes;

internal static class JsonSecurityGuard
{
    public static bool TryPushExtraChildren(SqlNode node, Stack<SqlNode> stack)
    {
        switch (node)
        {
            case JsonObjectExpression jsonObj:
                for (int i = jsonObj.Fields.Count - 1; i >= 0; i--)
                {
                    stack.Push(jsonObj.Fields[i].Value);
                }
                return true;
            case JsonArrayAggExpression jsonArr:
                if (jsonArr.OrderBy != null)
                {
                    for (int i = jsonArr.OrderBy.Count - 1; i >= 0; i--)
                    {
                        stack.Push(jsonArr.OrderBy[i]);
                    }
                }
                stack.Push(jsonArr.Element);
                return true;
            case SubstringExpression sub:
                stack.Push(sub.Source);
                stack.Push(sub.Start);
                if (sub.Length != null) stack.Push(sub.Length);
                return true;
            case TrimExpression trim:
                stack.Push(trim.Source);
                if (trim.Characters != null) stack.Push(trim.Characters);
                return true;
            case DateFunctionExpression date:
                stack.Push(date.Source);
                return true;
            case PositionExpression pos:
                stack.Push(pos.Needle);
                stack.Push(pos.Haystack);
                return true;
            default:
                return false;
        }
    }

    public static void PushContainsColumnChildren(Expression expr, Stack<Expression> stack)
    {
        switch (expr)
        {
            case JsonObjectExpression jsonObj:
                foreach (var field in jsonObj.Fields) stack.Push(field.Value);
                break;
            case JsonArrayAggExpression jsonArr:
                if (jsonArr.OrderBy != null)
                {
                    foreach (var item in jsonArr.OrderBy) stack.Push(item.Expression);
                }
                stack.Push(jsonArr.Element);
                break;
        }
    }

    public static void CheckOrderByMasked(
        JsonArrayAggExpression node,
        List<(string TableName, string? Alias)> specTables,
        Action<string, string?, SqlNode, string> ensureNoMasked)
    {
        if (node.OrderBy is not { Count: > 0 } orderBy)
        {
            return;
        }

        for (int i = 0; i < specTables.Count; i++)
        {
            var (tbl, alias) = specTables[i];
            for (int j = 0; j < orderBy.Count; j++)
            {
                ensureNoMasked(tbl, alias, orderBy[j], "ORDER BY");
            }
        }
    }
}
