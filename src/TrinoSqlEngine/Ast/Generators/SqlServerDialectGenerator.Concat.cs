namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Collections.Generic;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>T-SQL emission of the <c>||</c> operator.</summary>
public sealed partial class SqlServerDialectGenerator
{
    protected override bool RequiresCustomBinaryFormat(BinaryExpression b) => b.Operator == BinaryOperator.Concat;

    /// <summary>
    /// T-SQL <c>+</c> adds two numbers, so every concatenation operand that is not provably text is converted with
    /// <c>CAST(x AS nvarchar(max))</c>: <c>3 || 5</c> is <c>'35'</c> (as on Oracle, Databricks and DuckDB), never <c>8</c>, and
    /// <c>'#' || id</c> never fails on the conversion of the literal. NULL still propagates. The left spine of a chain is
    /// emitted iteratively, so a long chain does not recurse.
    /// </summary>
    protected override void FormatBinaryExpression(ref ValueStringBuilder builder, BinaryExpression b, SqlEmitterContext context)
    {
        if (b.Operator != BinaryOperator.Concat)
        {
            base.FormatBinaryExpression(ref builder, b, context);
            return;
        }

        var rights = new List<Expression>();
        Expression cur = b;
        while (cur is BinaryExpression { Operator: BinaryOperator.Concat } chain)
        {
            if (rights.Count > 0)
            {
                context.Tick();
            }

            rights.Add(chain.Right);
            cur = chain.Left;
        }

        FormatConcatOperand(ref builder, cur, context);
        for (int i = rights.Count - 1; i >= 0; i--)
        {
            builder.Append(" + ");
            FormatConcatOperand(ref builder, rights[i], context);
        }
    }

    private void FormatConcatOperand(ref ValueStringBuilder builder, Expression operand, SqlEmitterContext context)
    {
        if (IsProvablyText(operand))
        {
            bool parens = operand is BinaryExpression;
            if (parens) builder.Append('(');
            GenerateExpression(operand, ref builder, context);
            if (parens) builder.Append(')');
            return;
        }

        builder.Append("CAST(");
        GenerateExpression(operand, ref builder, context);
        builder.Append(" AS nvarchar(max))");
    }

    private static bool IsProvablyText(Expression operand) => operand switch
    {
        ParenthesizedExpression p => IsProvablyText(p.Expression),
        LiteralExpression { Type: LiteralType.String } => true,
        PolicyParameterExpression { Type: SqlParameterType.String } => true,
        BinaryExpression { Operator: BinaryOperator.Concat } => true,
        CastExpression { IsNativeType: false } cast => IsTextTypeName(cast.TargetType),
        _ => false
    };

    private static bool IsTextTypeName(string typeName)
    {
        var name = typeName.AsSpan().Trim();
        return name.StartsWith("varchar", StringComparison.OrdinalIgnoreCase) || name.StartsWith("char", StringComparison.OrdinalIgnoreCase);
    }
}
