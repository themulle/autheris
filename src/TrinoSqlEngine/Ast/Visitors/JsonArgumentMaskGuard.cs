namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Security;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;

/// <summary>
/// #1966: <c>JSON_VALUE</c>/<c>JSON_EXISTS</c> never read a masked column; there is no masking-preserving form. A masked column anywhere in a
/// JSON argument is refused with <see cref="MaskedColumnPredicateException"/>:
/// <list type="bullet">
/// <item>WHERE, HAVING, JOIN ON and ORDER BY: the predicate guards of the security visitor already refuse every masked column there.</item>
/// <item>Projections (including CASE, aggregate and window arguments) and GROUP BY: <see cref="Check"/>, before the aggregate guard, with the
/// scope rules of the aggregate guard (catalog tables, derived and CTE sources, enclosing blocks).</item>
/// <item>UPDATE and DELETE: <see cref="CheckDml"/> against the masked columns of the target, independent of the DML guard switches.</item>
/// </list>
/// MERGE is refused for governed writes, and the builder refuses a subquery in a JSON argument.
/// </summary>
internal static class JsonArgumentMaskGuard
{
    private const string Message = "A masked column must not be referenced in a JSON_VALUE or JSON_EXISTS argument.";

    /// <summary>
    /// Runs <paramref name="checkScope"/> (the aggregate guard's scope check, which refuses any masked column of the block) on every JSON
    /// argument of the projections and GROUP BY of <paramref name="node"/>, without entering nested statements (they are blocks of their own).
    /// </summary>
    public static void Check(QuerySpecification node, Action<SqlNode> checkScope)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(checkScope);
        if (CollectArguments(node) is not { } arguments) return;

        foreach (var argument in arguments)
        {
            try
            {
                checkScope((SqlNode)argument!);
            }
            catch (SecurityException ex) when (ex is not MaskedColumnPredicateException)
            {
                throw Refusal();
            }
        }
    }

    /// <summary>UPDATE and DELETE: a JSON argument must not read a masked column of the target (subqueries are refused in these statements).</summary>
    public static void CheckDml(ISet<string> maskedColumns, ICollection<string> targetNames, params SqlNode?[] parts)
    {
        if (maskedColumns.Count == 0) return;

        foreach (var part in parts)
        {
            if (part is null || CollectArguments(part) is not { } arguments) continue;
            if (DmlMaskedReadGuard.FindViolation(maskedColumns, targetNames, arguments.ToArray()) is not null)
            {
                throw Refusal();
            }
        }
    }

    private static MaskedColumnPredicateException Refusal()
    {
        var ex = new MaskedColumnPredicateException(Message);
        ex.Data["FILTER_ON_MASKED_COLUMN"] = true;
        return ex;
    }

    private static List<object?>? CollectArguments(SqlNode root)
    {
        List<object?>? arguments = null;
        var stack = new Stack<SqlNode>();
        if (root is QuerySpecification spec)
        {
            for (int i = spec.Projections.Count - 1; i >= 0; i--) stack.Push(spec.Projections[i]);
            if (spec.GroupBy != null) stack.Push(spec.GroupBy);
        }
        else
        {
            stack.Push(root);
        }

        while (stack.Count > 0)
        {
            ExecutionStackGuard.Ensure();
            switch (stack.Pop())
            {
                case JsonValueExpression json:
                    (arguments ??= []).Add(json.Input);
                    break;
                case JsonExistsExpression json:
                    (arguments ??= []).Add(json.Input);
                    break;
                case SelectStatement:
                    break;
                case var other:
                    foreach (var child in other.EnumerateChildren()) stack.Push(child);
                    break;
            }
        }

        return arguments;
    }
}
