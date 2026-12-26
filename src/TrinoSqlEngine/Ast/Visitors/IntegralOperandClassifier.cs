namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;

/// <summary>
/// Marks <see cref="BinaryExpression"/> division nodes whose left and right operands are both provably
/// integral (integer literals, casts to integral types, catalog columns declared with an integral SQL type,
/// and arithmetic compositions thereof). Unknown or non-integral types leave <c>IsIntegralDivision</c> false.
/// </summary>
internal sealed class IntegralOperandClassifier(ITableCatalog catalog, bool widenIntegralAverages = false) : ColumnScopeTracker(catalog)
{
    private static readonly Regex IntegralTypeRegex = new(
        @"\A(?:tinyint|smallint|int|integer|bigint|int2|int4|int8)(?:\s*\(\s*\d{1,5}\s*\))?\z|\A(?:number|decimal|numeric)\s*\(\s*\d{1,5}\s*(?:,\s*0+\s*)?\)\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    // SQL Server averages only these as integers; it averages decimal(p,0) exactly as decimal(38,6).
    private static readonly Regex MachineIntegerTypeRegex = new(
        @"\A(?:tinyint|smallint|int|integer|bigint|int2|int4|int8)(?:\s*\(\s*\d{1,5}\s*\))?\z",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private HashSet<OrderByClause>? _selectOrderBys;

    /// <summary>The integral arithmetic nodes; true when every operand has a machine integer type.</summary>
    private Dictionary<Expression, bool>? _integralNodes;

    public override SqlNode VisitSelectStatement(SelectStatement node)
    {
        if (node.OrderBy is not null && node.Body is QuerySpecification)
        {
            (_selectOrderBys ??= new(ReferenceEqualityComparer.Instance)).Add(node.OrderBy);
        }

        return base.VisitSelectStatement(node);
    }

    public override SqlNode VisitOrderByClause(OrderByClause node)
    {
        if (_selectOrderBys is null || !_selectOrderBys.Remove(node) || !PushLastBlock())
        {
            return base.VisitOrderByClause(node);
        }

        try
        {
            return base.VisitOrderByClause(node);
        }
        finally
        {
            PopBlock();
        }
    }

    /// <summary>
    /// SQL Server averages an operand of a machine integer type as an integer (the average of 1 and 2 is 1); Trino returns a fraction. With
    /// <c>widenIntegralAverages</c> such an <c>avg</c> is marked, and the dialect generator casts its operand to floating point (after the security passes).
    /// </summary>
    public override SqlNode VisitFunctionCallExpression(FunctionCallExpression node)
    {
        var visited = (FunctionCallExpression)base.VisitFunctionCallExpression(node);
        if (widenIntegralAverages
            && visited.Name.Parts.Count == 1
            && string.Equals(visited.Name.Parts[0].Value, "avg", StringComparison.OrdinalIgnoreCase)
            && visited.Arguments.Count == 1
            && IsIntegral(visited.Arguments[0], machineOnly: true))
        {
            return visited with { WidenIntegralOperand = true };
        }

        return visited;
    }

    public override SqlNode VisitBinaryExpression(BinaryExpression node)
    {
        if (!SqlAstBuilder.CanUnrollLeftSpine(node.Operator)
            || node.Left is not BinaryExpression lb
            || !SqlAstBuilder.SameChainFamily(node.Operator, lb.Operator))
        {
            var left = (Expression)Visit(node.Left);
            var right = (Expression)Visit(node.Right);
            return ClassifyBinary(node, left, right);
        }

        var spine = new List<BinaryExpression>();
        Expression cur = node;
        while (cur is BinaryExpression cb && SqlAstBuilder.SameChainFamily(node.Operator, cb.Operator))
        {
            if (spine.Count > 0)
            {
                TickVisit();
            }

            spine.Add(cb);
            cur = cb.Left;
        }

        var acc = (Expression)Visit(cur);
        for (int i = spine.Count - 1; i >= 0; i--)
        {
            var original = spine[i];
            var right = (Expression)Visit(original.Right);
            acc = ClassifyBinary(original, acc, right);
        }

        return acc;
    }

    private BinaryExpression ClassifyBinary(BinaryExpression original, Expression left, Expression right)
    {
        bool isIntegral = IsArithmeticIntegralOperator(original.Operator) && IsIntegral(left) && IsIntegral(right);
        bool isIntegralDivision = original.Operator == BinaryOperator.Divide && isIntegral;

        var result = left == original.Left && right == original.Right && isIntegralDivision == original.IsIntegralDivision
            ? original
            : original with { Left = left, Right = right, IsIntegralDivision = isIntegralDivision };

        if (isIntegral)
        {
            (_integralNodes ??= new(ReferenceEqualityComparer.Instance))[result] = IsIntegral(left, machineOnly: true) && IsIntegral(right, machineOnly: true);
        }

        return result;
    }

    private static bool IsArithmeticIntegralOperator(BinaryOperator op) =>
        op is BinaryOperator.Add or BinaryOperator.Subtract or BinaryOperator.Multiply or BinaryOperator.Divide or BinaryOperator.Modulo;

    private bool IsIntegral(Expression expr, bool machineOnly = false)
    {
        while (true)
        {
            if (_integralNodes is not null && _integralNodes.TryGetValue(expr, out var machine))
            {
                return machine || !machineOnly;
            }

            switch (expr)
            {
                case ParenthesizedExpression p:
                    expr = p.Expression;
                    continue;
                case UnaryExpression { Operator: UnaryOperator.Negate } u:
                    expr = u.Operand;
                    continue;
                case LiteralExpression { Type: LiteralType.Integer }:
                    return true;
                case CastExpression cast:
                    return IsType(cast.TargetType);
                case ColumnReference:
                    return ResolveColumn(expr) is { } resolved && IsType(resolved.DataType);
                case BinaryExpression b when b.Operator == BinaryOperator.Divide:
                    return b.IsIntegralDivision;
                case FunctionCallExpression call:
                    return IsIntegralFunction(call);
                default:
                    return false;
            }
        }

        bool IsType(string? dataType) => IsIntegralTypeName(dataType) && (!machineOnly || MachineIntegerTypeRegex.IsMatch(dataType!.Trim()));
    }

    /// <summary>Functions whose result is an integer in Trino whatever their operand: counts and string lengths.</summary>
    private static bool IsIntegralFunction(FunctionCallExpression call) =>
        call.Name.Parts.Count == 1
        && call.Name.Parts[0].Value.ToLowerInvariant() is "count" or "length" or "char_length" or "character_length" or "cardinality";

    internal static bool IsIntegralTypeName(string? dataType) =>
        !string.IsNullOrWhiteSpace(dataType) && IntegralTypeRegex.IsMatch(dataType.Trim());
}
