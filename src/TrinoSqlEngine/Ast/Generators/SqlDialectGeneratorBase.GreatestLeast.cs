using System;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;

namespace TrinoSqlEngine.Ast.Generators;

/// <summary>
/// Trino <c>greatest</c>/<c>least</c> return NULL when any argument is NULL, while several backends skip NULL arguments. The generated
/// SQL therefore carries an explicit NULL guard on every dialect, so a row filter built on these functions decides the same way everywhere.
/// </summary>
public abstract partial class SqlDialectGeneratorBase
{
    private const int MaxGreatestLeastArguments = 8;
    private const int MaxGreatestLeastExpansion = 64;

    /// <summary>
    /// True when the dialect has no native <c>GREATEST</c>/<c>LEAST</c> (SQL Server before 2022): the call is rebuilt as a pure CASE expression.
    /// </summary>
    protected virtual bool GreatestLeastAsPureCase => false;

    /// <summary>
    /// Matches on the last name part, ignoring quoting, so a quoted or schema-qualified spelling cannot reach the native function.
    /// </summary>
    private static bool IsGreatestLeast(FunctionCallExpression fn, out bool greatest)
    {
        greatest = false;
        if (fn.Name.Parts.Count == 0)
        {
            return false;
        }

        string name = fn.Name.Parts[^1].Value;
        if (name.Equals("greatest", StringComparison.OrdinalIgnoreCase))
        {
            greatest = true;
            return true;
        }

        return name.Equals("least", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Maximum number of times one argument is emitted: n + 1 for the pure CASE form, 2 for the guard form.</summary>
    private int GreatestLeastMultiplicity(int argumentCount) => GreatestLeastAsPureCase ? argumentCount + 1 : 2;

    /// <summary>
    /// Number of times a dialect emits the input of a JSON value/exists call (the malformed-JSON guard repeats it). One for dialects that
    /// emit the input once.
    /// </summary>
    protected virtual int JsonInputMultiplicity => 1;

    /// <summary>
    /// Emission factor of a subtree: how many times its most repeated operand is written. Operands that a construct repeats multiply along
    /// nesting, so the factor is bounded before any text is emitted. Saturates at <c>MaxGreatestLeastExpansion + 1</c>.
    /// </summary>
    private int OperandRepetitionFactor(SqlNode node)
    {
        ExecutionStackGuard.Ensure();
        if (node is FunctionCallExpression call && IsGreatestLeast(call, out _))
        {
            int nested = 1;
            foreach (Expression argument in call.Arguments)
            {
                nested = Math.Max(nested, OperandRepetitionFactor(argument));
            }

            return Saturate((long)GreatestLeastMultiplicity(call.Arguments.Count) * nested);
        }

        Expression? repeatedInput = node switch
        {
            JsonValueExpression value when JsonInputMultiplicity > 1 => value.Input,
            JsonExistsExpression exists when JsonInputMultiplicity > 1 => exists.Input,
            _ => null,
        };

        int max = 1;
        foreach (SqlNode child in node.EnumerateChildren())
        {
            int factor = OperandRepetitionFactor(child);
            if (ReferenceEquals(child, repeatedInput))
            {
                factor = Saturate((long)JsonInputMultiplicity * factor);
            }

            max = Math.Max(max, factor);
        }

        return repeatedInput is not null ? Math.Max(max, JsonInputMultiplicity) : max;
    }

    private static int Saturate(long total) => total > MaxGreatestLeastExpansion ? MaxGreatestLeastExpansion + 1 : (int)total;

    /// <summary>Rejects, before anything is emitted, a repeating construct whose nested repetition exceeds the bound.</summary>
    private void EnsureRepetitionBound(SqlNode node, string construct)
    {
        if (OperandRepetitionFactor(node) > MaxGreatestLeastExpansion)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, construct + " nesting depth");
        }
    }

    /// <summary>Called by a dialect before it emits a JSON value/exists call with a repeated input.</summary>
    protected void EnsureJsonRepetitionBound(Expression json) => EnsureRepetitionBound(json, "json function");

    private static bool ContainsSubqueryOrVolatile(SqlNode node)
    {
        ExecutionStackGuard.Ensure();
        switch (node)
        {
            case ExistsExpression or ScalarSubqueryExpression or InSubqueryExpression or QuantifiedComparisonExpression or CurrentDateTimeExpression:
                return true;
            case FunctionCallExpression call when call.Name.Parts.Count > 0 && SqlFunctionVolatility.IsVolatileName(call.Name.Parts[^1].Value):
                return true;
        }

        foreach (SqlNode child in node.EnumerateChildren())
        {
            if (ContainsSubqueryOrVolatile(child))
            {
                return true;
            }
        }

        return false;
    }

    private void GenerateGreatestLeast(FunctionCallExpression fn, bool greatest, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (fn.Name.Parts.Count != 1)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "qualified greatest/least");
        }

        int n = fn.Arguments.Count;
        if (n == 0 || n > MaxGreatestLeastArguments)
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "greatest/least argument count");
        }

        EnsureRepetitionBound(fn, "greatest/least");

        if (GreatestLeastAsPureCase)
        {
            if (n > 1)
            {
                foreach (Expression argument in fn.Arguments)
                {
                    if (ContainsSubqueryOrVolatile(argument))
                    {
                        throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "greatest/least with a subquery or nondeterministic argument");
                    }
                }
            }

            EmitPureCaseGreatestLeast(fn, greatest, ref builder, context);
            return;
        }

        builder.Append("CASE WHEN ");
        for (int i = 0; i < n; i++)
        {
            if (i > 0) builder.Append(" OR ");
            EmitParenthesized(fn.Arguments[i], ref builder, context);
            builder.Append(" IS NULL");
        }

        builder.Append(" THEN NULL ELSE ");
        FormatFunctionName(ref builder, fn.Name, context);
        builder.Append('(');
        for (int i = 0; i < n; i++)
        {
            if (i > 0) builder.Append(", ");
            GenerateExpression(fn.Arguments[i], ref builder, context);
        }

        builder.Append(") END");
    }

    private void EmitPureCaseGreatestLeast(FunctionCallExpression fn, bool greatest, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        int n = fn.Arguments.Count;
        if (n == 1)
        {
            EmitParenthesized(fn.Arguments[0], ref builder, context);
            return;
        }

        string op = greatest ? " >= " : " <= ";
        builder.Append("CASE WHEN ");
        for (int i = 0; i < n; i++)
        {
            if (i > 0) builder.Append(" OR ");
            EmitParenthesized(fn.Arguments[i], ref builder, context);
            builder.Append(" IS NULL");
        }

        builder.Append(" THEN NULL");
        for (int i = 0; i < n - 1; i++)
        {
            builder.Append(" WHEN ");
            for (int j = i + 1; j < n; j++)
            {
                if (j > i + 1) builder.Append(" AND ");
                EmitParenthesized(fn.Arguments[i], ref builder, context);
                builder.Append(op);
                EmitParenthesized(fn.Arguments[j], ref builder, context);
            }

            builder.Append(" THEN ");
            EmitParenthesized(fn.Arguments[i], ref builder, context);
        }

        builder.Append(" ELSE ");
        EmitParenthesized(fn.Arguments[n - 1], ref builder, context);
        builder.Append(" END");
    }

    private void EmitParenthesized(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        builder.Append('(');
        GenerateExpression(expression, ref builder, context);
        builder.Append(')');
    }
}
