namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Kind = TrinoSqlEngine.Ast.Security.MaskedAggregateTypeKind;

/// <summary>
/// The result of a derivation: a type, <see cref="Neutral"/> (a NULL or a client parameter, which takes the type of its context) or
/// <see cref="Unknown"/>.
/// </summary>
internal readonly record struct MaskedAggregateDerivedType(bool IsNeutral, MaskedAggregateType? Type)
{
    public static readonly MaskedAggregateDerivedType Unknown;
    public static readonly MaskedAggregateDerivedType Neutral = new(true, null);

    public static implicit operator MaskedAggregateDerivedType(MaskedAggregateType type) => new(false, type);
}

/// <summary>
/// Issue #2022: the result type of a projection item over a masked aggregate, from the statement text and the catalog only. A direct aggregate
/// of a column (also inside COALESCE or NULLIF) gets the type the database reports; arithmetic gets the right family. Anything outside the
/// closed rules has no type, and the caller refuses the item.
/// </summary>
internal sealed class MaskedAggregateTypeDeriver(ITableCatalog catalog, TargetSqlDialect dialect)
    : QueryColumnTracer<MaskedAggregateDerivedType>(catalog, dialect)
{
    private static readonly MaskedAggregateType Unconstrained = new(Kind.Decimal);

    /// <summary>PostgreSQL and Oracle drop precision and scale of a computed decimal.</summary>
    private bool DropsDecimalArguments => Dialect is TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle;

    /// <summary>The type of <paramref name="item"/> in <paramref name="scope"/> when it is known and the dialect can spell it.</summary>
    public bool TryDerive(Expression item, QueryBlockScope<MaskedAggregateDerivedType> scope, out MaskedAggregateType type)
    {
        var derived = Derive(item, scope);
        type = derived.Type ?? default;
        return derived.Type is { } known && known.IsSupportedOn(Dialect);
    }

    // ---- expressions ----

    protected override MaskedAggregateDerivedType FromCatalog(TableCatalogEntry table, CatalogColumn column) =>
        MaskedAggregateColumnTypes.FromCatalog(column.DataType, Dialect) is { } type ? type : MaskedAggregateDerivedType.Unknown;

    protected override MaskedAggregateDerivedType Derive(Expression expression, QueryBlockScope<MaskedAggregateDerivedType> scope)
    {
        ExecutionStackGuard.Ensure();
        switch (expression)
        {
            case ColumnReference column:
                for (var current = scope; current is not null; current = current.Parent)
                {
                    if (current.Resolve(column) is { } found) return found.Fact;
                }

                return MaskedAggregateDerivedType.Unknown;
            case ParameterReference:
                return MaskedAggregateDerivedType.Neutral;
            case LiteralExpression literal:
                return Literal(literal);
            case TypedLiteralExpression typed:
                return new MaskedAggregateType(typed.Kind switch
                {
                    TypedLiteralKind.Date => Kind.Date,
                    TypedLiteralKind.Time => Kind.Time,
                    _ => Kind.Timestamp
                });
            case CastExpression { IsNativeType: false } cast:
                return MaskedAggregateColumnTypes.FromCast(cast.TargetType, Dialect) is { } target ? target : MaskedAggregateDerivedType.Unknown;
            case ParenthesizedExpression parenthesized:
                return Derive(parenthesized.Expression, scope);
            case UnaryExpression { Operator: UnaryOperator.Negate } negated:
                return Computed(OnlyNumeric(Derive(negated.Operand, scope)));
            case BinaryExpression { Operator: BinaryOperator.Concat }:
                return new MaskedAggregateType(Kind.Varchar);
            case BinaryExpression { Operator: BinaryOperator.Add or BinaryOperator.Subtract or BinaryOperator.Multiply or BinaryOperator.Divide or BinaryOperator.Modulo } binary:
                return Arithmetic(binary, scope);
            case CaseExpression searched:
                return CommonOf(searched.WhenClauses.Select(w => w.Result).Concat(searched.ElseResult is { } other ? [other] : []), scope);
            case FunctionCallExpression { Name.IsSimple: true } call:
                return Call(call, scope);
            default:
                return MaskedAggregateDerivedType.Unknown;
        }
    }

    private static MaskedAggregateDerivedType Literal(LiteralExpression literal)
    {
        switch (literal)
        {
            case { Type: LiteralType.Null } or { Value: null }:
                return MaskedAggregateDerivedType.Neutral;
            case { Type: LiteralType.Boolean }:
                return new MaskedAggregateType(Kind.Boolean);
            case { Type: LiteralType.Integer }:
                long value = Convert.ToInt64(literal.Value, CultureInfo.InvariantCulture);
                return new MaskedAggregateType(value is >= int.MinValue and <= int.MaxValue ? Kind.Integer : Kind.BigInt);
            case { Type: LiteralType.Decimal, Value: decimal number }:
                string digits = Math.Abs(number).ToString(CultureInfo.InvariantCulture).Replace(".", string.Empty, StringComparison.Ordinal).TrimStart('0');
                return MaskedAggregateType.Decimal(Math.Max(1, Math.Max(digits.Length, number.Scale)), number.Scale);
            case { Type: LiteralType.String }:
                return new MaskedAggregateType(Kind.Varchar);
            default:
                return MaskedAggregateDerivedType.Unknown;
        }
    }

    private MaskedAggregateDerivedType Call(FunctionCallExpression call, QueryBlockScope<MaskedAggregateDerivedType> scope)
    {
        string name = call.Name.SimpleName.ToLowerInvariant();
        int count = call.Arguments.Count;
        MaskedAggregateDerivedType Argument() => Derive(call.Arguments[0], scope);
        switch (name)
        {
            case "count" when call.IsStar || count == 1:
                return Dialect switch
                {
                    TargetSqlDialect.SqlServer => new MaskedAggregateType(Kind.Integer),
                    TargetSqlDialect.Oracle => Unconstrained,
                    _ => new MaskedAggregateType(Kind.BigInt)
                };
            case "count_big" when call.IsStar || count == 1:
                return new MaskedAggregateType(Kind.BigInt);
            case "sum" when count == 1:
                return Sum(Argument());
            case "avg" when count == 1:
                // A widened average is computed in floating point: the generator casts its integral operand.
                return call.WidenIntegralOperand ? new MaskedAggregateType(Kind.Double) : Average(Argument());
            case "stddev" or "stddev_pop" or "stddev_samp" or "variance" or "var_pop" or "var_samp" or "stdev" or "stdevp" or "var" or "varp" when count == 1:
                return OnlyNumeric(Argument()).Type is not { } input ? MaskedAggregateDerivedType.Unknown
                    : DropsDecimalArguments && !IsFloating(input) ? Unconstrained
                    : Floating(input);
            case "string_agg" or "listagg" when count is 1 or 2:
                return new MaskedAggregateType(Kind.Varchar);
            case "min" or "max" when count == 1:
                return Argument() is { Type: { Kind: not Kind.Boolean } } extreme ? Computed(extreme) : MaskedAggregateDerivedType.Unknown;
            case "any_value" when count == 1:
                return Computed(Argument());
            case "first_value" or "last_value" when count == 1 && call.Window is not null:
                return Computed(Argument());
            case "lag" or "lead" when count is >= 1 and <= 3 && call.Window is not null:
                return Computed(Argument());
            case "abs" when count == 1:
            case "round" when count is 1 or 2:
                return Computed(OnlyNumeric(Argument()));
            case "nullif" when count == 2:
                return Argument();
            case "coalesce" when count >= 1:
                return CommonOf(call.Arguments, scope);
            default:
                return MaskedAggregateDerivedType.Unknown;
        }
    }

    /// <summary>
    /// The result of a function or an aggregate that returns the type of its argument: PostgreSQL and Oracle drop precision and scale, and on
    /// Oracle an integer is a NUMBER with a precision too.
    /// </summary>
    private MaskedAggregateDerivedType Computed(MaskedAggregateDerivedType argument) =>
        argument.Type is { Kind: Kind.Decimal } && DropsDecimalArguments || argument.Type is { } type && IsInteger(type) && Dialect == TargetSqlDialect.Oracle
            ? Unconstrained
            : argument;

    /// <summary>A computed floating value: Oracle keeps a BINARY_FLOAT, the other databases widen it.</summary>
    private MaskedAggregateDerivedType Floating(MaskedAggregateType argument) =>
        new MaskedAggregateType(Dialect == TargetSqlDialect.Oracle && argument.Kind == Kind.Real ? Kind.Real : Kind.Double);

    private MaskedAggregateDerivedType Sum(MaskedAggregateDerivedType argument)
    {
        if (argument.Type is not { } type) return MaskedAggregateDerivedType.Unknown;
        switch (type.Kind)
        {
            case Kind.TinyInt or Kind.SmallInt or Kind.Integer or Kind.BigInt:
                bool big = type.Kind == Kind.BigInt;
                return Dialect switch
                {
                    TargetSqlDialect.SqlServer => new MaskedAggregateType(big ? Kind.BigInt : Kind.Integer),
                    TargetSqlDialect.PostgreSql => big ? Unconstrained : new MaskedAggregateType(Kind.BigInt),
                    TargetSqlDialect.Oracle => Unconstrained,
                    TargetSqlDialect.Databricks => new MaskedAggregateType(Kind.BigInt),
                    _ => MaskedAggregateType.Decimal(38, 0)
                };
            case Kind.Decimal:
                if (DropsDecimalArguments || type is not { Precision: { } p, Scale: { } s }) return Unconstrained;
                return MaskedAggregateType.Decimal(Dialect == TargetSqlDialect.Databricks ? Math.Min(38, p + 10) : 38, s);
            case Kind.Real when Dialect == TargetSqlDialect.PostgreSql:
                return type;
            case Kind.Real or Kind.Double:
                return Floating(type);
            default:
                return MaskedAggregateDerivedType.Unknown;
        }
    }

    private MaskedAggregateDerivedType Average(MaskedAggregateDerivedType argument)
    {
        if (argument.Type is not { } type) return MaskedAggregateDerivedType.Unknown;
        switch (type.Kind)
        {
            case Kind.TinyInt or Kind.SmallInt or Kind.Integer or Kind.BigInt:
                return DropsDecimalArguments ? Unconstrained
                    : Dialect == TargetSqlDialect.SqlServer ? new MaskedAggregateType(type.Kind == Kind.BigInt ? Kind.BigInt : Kind.Integer)
                    : new MaskedAggregateType(Kind.Double);
            case Kind.Decimal:
                if (DropsDecimalArguments || type is not { Precision: { } p, Scale: { } s }) return Unconstrained;
                return Dialect switch
                {
                    TargetSqlDialect.SqlServer => MaskedAggregateType.Decimal(38, Math.Max(s, 6)),
                    TargetSqlDialect.Databricks => MaskedAggregateType.Decimal(Math.Min(38, p + 4), Math.Min(38, s + 4)),
                    _ => new MaskedAggregateType(Kind.Double)
                };
            case Kind.Real or Kind.Double:
                return Floating(type);
            default:
                return MaskedAggregateDerivedType.Unknown;
        }
    }

    /// <summary>The right family: double if a side is double, an integer if both are, otherwise decimal.</summary>
    private MaskedAggregateDerivedType Arithmetic(BinaryExpression root, QueryBlockScope<MaskedAggregateDerivedType> scope)
    {
        // A long operator chain is left-deep; it is folded without recursion.
        var chain = new Stack<BinaryExpression>();
        Expression current = root;
        while (current is BinaryExpression { Operator: BinaryOperator.Add or BinaryOperator.Subtract or BinaryOperator.Multiply or BinaryOperator.Divide or BinaryOperator.Modulo } b)
        {
            chain.Push(b);
            current = b.Left;
        }

        var result = Derive(current, scope);
        while (chain.Count > 0)
        {
            var step = chain.Pop();
            result = Arithmetic(step, result, Derive(step.Right, scope));
        }

        return result;
    }

    private MaskedAggregateDerivedType Arithmetic(BinaryExpression operation, MaskedAggregateDerivedType left, MaskedAggregateDerivedType right)
    {
        if (left.IsNeutral && right.IsNeutral) return MaskedAggregateDerivedType.Neutral;
        if (left.IsNeutral) left = right;
        if (right.IsNeutral) right = left;
        if (OnlyNumeric(left).Type is not { } a || OnlyNumeric(right).Type is not { } b) return MaskedAggregateDerivedType.Unknown;
        if (IsFloating(a) || IsFloating(b)) return new MaskedAggregateType(Kind.Double);

        bool integers = IsInteger(a) && IsInteger(b);
        if (operation is { Operator: BinaryOperator.Divide, IsIntegralDivision: false } &&
            (Dialect == TargetSqlDialect.DuckDb || (Dialect == TargetSqlDialect.Databricks && integers)))
        {
            return new MaskedAggregateType(Kind.Double);   // the operator the generator emits here is a float division
        }

        if (DropsDecimalArguments && (!integers || Dialect == TargetSqlDialect.Oracle)) return Unconstrained;
        if (integers) return new MaskedAggregateType(a.Kind == Kind.BigInt || b.Kind == Kind.BigInt ? Kind.BigInt : Kind.Integer);

        int sa = AsDecimal(a).Scale ?? 0, sb = AsDecimal(b).Scale ?? 0;
        return MaskedAggregateType.Decimal(38, Math.Min(38, operation.Operator switch
        {
            BinaryOperator.Multiply => sa + sb,
            BinaryOperator.Divide => Math.Max(6, sa),
            _ => Math.Max(sa, sb)
        }));
    }

    private MaskedAggregateDerivedType CommonOf(IEnumerable<Expression> branches, QueryBlockScope<MaskedAggregateDerivedType> scope) =>
        branches.Select(b => Derive(b, scope)).Aggregate(MaskedAggregateDerivedType.Neutral, Common);

    /// <summary>The type two branches share; neutral branches do not count, and unrelated types have none.</summary>
    protected override MaskedAggregateDerivedType Common(MaskedAggregateDerivedType left, MaskedAggregateDerivedType right)
    {
        if (left.IsNeutral) return right;
        if (right.IsNeutral || left == right) return left;
        if (left.Type is not { } a || right.Type is not { } b) return MaskedAggregateDerivedType.Unknown;
        if (OnlyNumeric(left).Type is null || OnlyNumeric(right).Type is null) return MaskedAggregateDerivedType.Unknown;
        if (IsFloating(a) || IsFloating(b)) return new MaskedAggregateType(Kind.Double);
        if (IsInteger(a) && IsInteger(b)) return a.Kind > b.Kind ? a : b;
        if (DropsDecimalArguments) return Unconstrained;

        var (da, db) = (AsDecimal(a), AsDecimal(b));
        if (da is not { Precision: { } pa, Scale: { } sa } || db is not { Precision: { } pb, Scale: { } sb }) return MaskedAggregateDerivedType.Unknown;
        int integral = Math.Max(pa - sa, pb - sb);
        int scale = Math.Min(Math.Max(sa, sb), 38 - integral);
        return MaskedAggregateType.Decimal(Math.Max(1, integral + scale), scale);
    }

    private static MaskedAggregateType AsDecimal(MaskedAggregateType type) => type.Kind switch
    {
        Kind.TinyInt => MaskedAggregateType.Decimal(3, 0),
        Kind.SmallInt => MaskedAggregateType.Decimal(5, 0),
        Kind.Integer => MaskedAggregateType.Decimal(10, 0),
        Kind.BigInt => MaskedAggregateType.Decimal(19, 0),
        _ => type
    };

    private static bool IsInteger(MaskedAggregateType type) => type.Kind is Kind.TinyInt or Kind.SmallInt or Kind.Integer or Kind.BigInt;

    private static bool IsFloating(MaskedAggregateType type) => type.Kind is Kind.Real or Kind.Double;

    private static MaskedAggregateDerivedType OnlyNumeric(MaskedAggregateDerivedType type) =>
        type.IsNeutral || (type.Type is { } known && (IsInteger(known) || IsFloating(known) || known.Kind == Kind.Decimal)) ? type : MaskedAggregateDerivedType.Unknown;
}
