namespace TrinoSqlEngine;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// Builds the NULL-safe seek predicate (rows strictly after the last delivered row in ORDER BY order, honouring per-dialect
/// NULLS FIRST / NULLS LAST placement) in the expanded OR form that every supported dialect evaluates the same way, and ANDs
/// it with the user's WHERE. Non-null cursor values are bound slots, never text; null leading values emit IS NULL / IS NOT NULL.
/// </summary>
internal static class KeysetSeekInjector
{
    public static SqlStatement Inject(
        SqlStatement userTree,
        KeysetShape shape,
        ImmutableArray<bool> nullsFirst,
        ImmutableArray<SqlParameterType?> types,
        IReadOnlyList<string?> columnTypes)
    {
        if (userTree is not SelectStatement { Body: QuerySpecification spec } select || shape.Table is null
            || shape.Columns.Length != nullsFirst.Length
            || shape.Columns.Length != types.Length
            || shape.Columns.Length != columnTypes.Count)
        {
            throw new KeysetSeekRejectedException();
        }

        var qualifier = shape.OuterQualifier ?? KeysetShapeAnalyzer.QualifierOf(shape.Table);
        Expression SlotExpr(int i) =>
            !shape.LeadingCases.IsDefaultOrEmpty && shape.LeadingCases[i] is { } leadingCase
                ? new ParenthesizedExpression(QualifyCase(leadingCase.OriginalExpression, qualifier))
                : new ColumnReference(new SqlQualifiedName(new[] { qualifier, shape.ColumnIdentifiers[i] }));
        Expression Slot(int i) => new KeysetSeekParameterExpression(i, types[i]!.Value, columnTypes[i]);

        Expression? seek = null;
        for (int i = 0; i < shape.Columns.Length; i++)
        {
            bool cursorIsNull = types[i] is null;
            Expression? after;
            if (cursorIsNull)
            {
                // When NULLs are LAST, nothing comes strictly after NULL on this column; omit this disjunct.
                if (!nullsFirst[i])
                {
                    continue;
                }

                // When NULLs are FIRST, every non-null value comes strictly after NULL.
                after = new UnaryExpression(UnaryOperator.IsNotNull, SlotExpr(i));
            }
            else
            {
                var cmp = new BinaryExpression(SlotExpr(i), shape.Descending[i] ? BinaryOperator.LessThan : BinaryOperator.GreaterThan, Slot(i));
                // Leading non-key columns or CASE expressions may evaluate to NULL: when NULLs sort LAST, NULL rows also come strictly after a non-null cursor value.
                // Trailing key columns are non-null, so plain comparison keeps index seeks clean.
                bool mayBeNull = i < shape.LeadingCount;
                after = !mayBeNull || nullsFirst[i]
                    ? cmp
                    : new ParenthesizedExpression(new BinaryExpression(cmp, BinaryOperator.Or, new UnaryExpression(UnaryOperator.IsNull, SlotExpr(i))));
            }

            Expression? term = null;
            for (int j = 0; j < i; j++)
            {
                Expression equal = types[j] is null
                    ? new UnaryExpression(UnaryOperator.IsNull, SlotExpr(j))
                    : new BinaryExpression(SlotExpr(j), BinaryOperator.Equal, Slot(j));
                term = term is null ? equal : new BinaryExpression(term, BinaryOperator.And, equal);
            }

            term = term is null ? after : new BinaryExpression(term, BinaryOperator.And, after);
            Expression group = new ParenthesizedExpression(term);
            seek = seek is null ? group : new BinaryExpression(seek, BinaryOperator.Or, group);
        }

        if (seek is null)
        {
            throw new KeysetSeekRejectedException();
        }

        Expression predicate = spec.Where is null
            ? new ParenthesizedExpression(seek)
            : new BinaryExpression(new ParenthesizedExpression(spec.Where), BinaryOperator.And, new ParenthesizedExpression(seek));
        return select with { Body = spec with { Where = predicate } };
    }

    /// <summary>True when <paramref name="expression"/> contains a seek slot (such a conjunct never satisfies a required-filter check).</summary>
    public static bool ContainsSeek(SqlNode expression)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(expression);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            if (node is KeysetSeekParameterExpression)
            {
                return true;
            }

            foreach (var child in node.EnumerateChildren())
            {
                stack.Push(child);
            }
        }

        return false;
    }

    private static CaseExpression QualifyCase(CaseExpression original, SqlIdentifier qualifier)
    {
        var whens = new WhenClause[original.WhenClauses.Count];
        for (int i = 0; i < original.WhenClauses.Count; i++)
        {
            var clause = original.WhenClauses[i];
            whens[i] = clause with { Result = QualifyResult(clause.Result, qualifier) };
        }

        var elseResult = original.ElseResult is null ? null : QualifyResult(original.ElseResult, qualifier);
        return original with { WhenClauses = whens, ElseResult = elseResult };
    }

    private static Expression QualifyResult(Expression expr, SqlIdentifier qualifier) =>
        expr is ColumnReference col
            ? new ColumnReference(new SqlQualifiedName(new[] { qualifier, col.Name.Parts[^1] }))
            : expr;
}
