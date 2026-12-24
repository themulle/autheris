namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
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
{
    private static readonly MaskedAggregateType Unconstrained = new(Kind.Decimal);

    /// <summary>PostgreSQL and Oracle drop precision and scale of a computed decimal.</summary>
    private bool DropsDecimalArguments => dialect is TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle;

    private readonly record struct OutputKey(SelectStatement Query, MaskedAggregateCteScope? Ctes, MaskedAggregateScope? Parent);

    // One definition is analysed once per scope, however many blocks read it, so the work stays linear in the statement.
    private readonly Dictionary<OutputKey, MaskedAggregateColumn[]?> _outputs = new(new ReferenceComparer());

    /// <summary>The type of <paramref name="item"/> in <paramref name="scope"/> when it is known and the dialect can spell it.</summary>
    public bool TryDerive(Expression item, MaskedAggregateScope scope, out MaskedAggregateType type)
    {
        var derived = Derive(item, scope);
        type = derived.Type ?? default;
        return derived.Type is { } known && known.IsSupportedOn(dialect);
    }

    // ---- sources and output columns ----

    public MaskedAggregateScope ScopeOf(TableSource? from, MaskedAggregateCteScope? ctes, MaskedAggregateScope? parent = null)
    {
        var scope = new MaskedAggregateScope(parent);
        if (from is not null) AddSources(from, ctes, scope);
        return scope;
    }

    private void AddSources(TableSource source, MaskedAggregateCteScope? ctes, MaskedAggregateScope scope)
    {
        ExecutionStackGuard.Ensure();
        switch (source)
        {
            case NamedTableSource named:
                var columns = NamedColumns(named.Name, ctes, out var table);
                scope.Sources.Add(new MaskedAggregateSource(named.Alias?.Value ?? named.Name.SimpleName, named.Alias is null ? table : null, columns));
                break;
            case JoinedTableSource join:
                AddSources(join.Left, ctes, scope);
                AddSources(join.Right, ctes, scope);
                break;
            case SubqueryTableSource sub:
                scope.Sources.Add(new MaskedAggregateSource(sub.Alias.Value, null, Renamed(OutputsOf(sub.Subquery, ctes, scope.Parent), sub.ColumnAliases)));
                break;
            case LateralTableSource lateral:
                scope.Sources.Add(new MaskedAggregateSource(lateral.Alias.Value, null, Renamed(OutputsOf(lateral.Subquery, ctes, scope), lateral.ColumnAliases)));
                break;
            default:
                scope.Sources.Add(new MaskedAggregateSource(string.Empty, null, null));
                break;
        }
    }

    private MaskedAggregateColumn[]? NamedColumns(SqlQualifiedName name, MaskedAggregateCteScope? ctes, out TableCatalogEntry? table)
    {
        table = null;
        if (MaskedAggregateCteScope.Find(ctes, name) is { } cte)
        {
            var query = cte.Definition.Query;
            if (cte.IsRecursive && query.Body is SetOperationQuery members)
            {
                // The anchor member decides names and types; it cannot see the CTE itself.
                QueryBody anchor = members;
                while (anchor is SetOperationQuery set) anchor = set.Left;
                query = _anchors.GetValue(query, q => q with { Body = anchor, OrderBy = null, Pagination = null });
            }

            return Renamed(OutputsOf(query, cte.Outer, parent: null), cte.Definition.ColumnAliases);
        }

        table = catalog.Resolve(name);
        return table?.Columns.Select(c =>
        {
            string dataType = c.DataType;
            return new MaskedAggregateColumn(c.Name, () => MaskedAggregateColumnTypes.FromCatalog(dataType, dialect) is { } type ? type : MaskedAggregateDerivedType.Unknown);
        }).ToArray();
    }

    // The rewritten anchor statement of a recursive CTE, one per definition, so the memo below finds it again.
    private readonly ConditionalWeakTable<SelectStatement, SelectStatement> _anchors = new();

    private static MaskedAggregateColumn[]? Renamed(MaskedAggregateColumn[]? columns, IReadOnlyList<SqlIdentifier>? aliases)
    {
        if (columns is null || aliases is not { Count: > 0 }) return columns;
        if (aliases.Count != columns.Length) return null;
        var renamed = new MaskedAggregateColumn[columns.Length];
        for (int i = 0; i < renamed.Length; i++) renamed[i] = columns[i].Renamed(aliases[i].Value);
        return renamed;
    }

    private MaskedAggregateColumn[]? OutputsOf(SelectStatement query, MaskedAggregateCteScope? ctes, MaskedAggregateScope? parent)
    {
        ExecutionStackGuard.Ensure();
        var key = new OutputKey(query, ctes, parent);
        if (_outputs.TryGetValue(key, out var known)) return known;

        var inner = ctes;
        foreach (var cte in query.With?.Ctes ?? [])
        {
            inner = new MaskedAggregateCteScope(SqlIdentifierHelper.FoldIdentifierForScope(cte.Name), cte, query.With!.IsRecursive, inner);
        }

        return _outputs[key] = OutputsOf(query.Body, inner, parent);
    }

    private MaskedAggregateColumn[]? OutputsOf(QueryBody body, MaskedAggregateCteScope? ctes, MaskedAggregateScope? parent)
    {
        ExecutionStackGuard.Ensure();
        switch (body)
        {
            case QuerySpecification spec:
                return OutputsOf(spec, ScopeOf(spec.From, ctes, parent));
            case SetOperationQuery set:
                var left = OutputsOf(set.Left, ctes, parent);
                var right = OutputsOf(set.Right, ctes, parent);
                if (left is null || right is null || left.Length != right.Length) return null;
                return left.Select((column, i) => new MaskedAggregateColumn(column.Name, () => Common(column.Type, right[i].Type))).ToArray();
            case ValuesQueryBody { Rows: { Count: > 0 } rows } when rows.All(r => r.Elements.Count == rows[0].Elements.Count):
                var empty = new MaskedAggregateScope(parent);
                return Enumerable.Range(0, rows[0].Elements.Count)
                    .Select(i => new MaskedAggregateColumn(null, () => rows.Select(r => Derive(r.Elements[i], empty)).Aggregate(Common)))
                    .ToArray();
            case TableQueryBody table:
                return NamedColumns(table.TableName, ctes, out _);
            default:
                return null;
        }
    }

    private MaskedAggregateColumn[]? OutputsOf(QuerySpecification spec, MaskedAggregateScope scope)
    {
        var columns = new List<MaskedAggregateColumn>(spec.Projections.Count);
        foreach (var item in spec.Projections)
        {
            switch (item)
            {
                case WildcardSelectItem wildcard:
                    if (WildcardColumns(wildcard, scope) is not { } expanded) return null;
                    OutputShapeKey.EnsureWidth((long)columns.Count + expanded.Count, dialect);
                    columns.AddRange(expanded);
                    break;
                case ColumnSelectItem column:
                    string? name = column.Alias?.Value ?? (column.Expression as ColumnReference)?.Name.SimpleName;
                    columns.Add(new MaskedAggregateColumn(name, () => Derive(column.Expression, scope)));
                    break;
                default:
                    return null;
            }
        }

        return [.. columns];
    }

    /// <summary>The columns a wildcard stands for, or null when they are not known.</summary>
    public static List<MaskedAggregateColumn>? WildcardColumns(WildcardSelectItem wildcard, MaskedAggregateScope scope)
    {
        var columns = new List<MaskedAggregateColumn>();
        bool matched = false;
        foreach (var source in scope.Sources)
        {
            if (wildcard.Qualifier is { } qualifier && !string.Equals(qualifier.SimpleName, source.Name, StringComparison.OrdinalIgnoreCase)) continue;
            if (source.Columns is null) return null;
            matched = true;
            columns.AddRange(source.Columns);
        }

        return matched ? columns : null;
    }

    // ---- expressions ----

    private MaskedAggregateDerivedType Derive(Expression expression, MaskedAggregateScope scope)
    {
        ExecutionStackGuard.Ensure();
        switch (expression)
        {
            case ColumnReference column:
                for (var current = scope; current is not null; current = current.Parent)
                {
                    if (current.Resolve(column) is { } found) return found.Type;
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
                return MaskedAggregateColumnTypes.FromCast(cast.TargetType, dialect) is { } target ? target : MaskedAggregateDerivedType.Unknown;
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

    private MaskedAggregateDerivedType Call(FunctionCallExpression call, MaskedAggregateScope scope)
    {
        string name = call.Name.SimpleName.ToLowerInvariant();
        int count = call.Arguments.Count;
        MaskedAggregateDerivedType Argument() => Derive(call.Arguments[0], scope);
        switch (name)
        {
            case "count" when call.IsStar || count == 1:
                return dialect switch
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
        argument.Type is { Kind: Kind.Decimal } && DropsDecimalArguments || argument.Type is { } type && IsInteger(type) && dialect == TargetSqlDialect.Oracle
            ? Unconstrained
            : argument;

    /// <summary>A computed floating value: Oracle keeps a BINARY_FLOAT, the other databases widen it.</summary>
    private MaskedAggregateDerivedType Floating(MaskedAggregateType argument) =>
        new MaskedAggregateType(dialect == TargetSqlDialect.Oracle && argument.Kind == Kind.Real ? Kind.Real : Kind.Double);

    private MaskedAggregateDerivedType Sum(MaskedAggregateDerivedType argument)
    {
        if (argument.Type is not { } type) return MaskedAggregateDerivedType.Unknown;
        switch (type.Kind)
        {
            case Kind.TinyInt or Kind.SmallInt or Kind.Integer or Kind.BigInt:
                bool big = type.Kind == Kind.BigInt;
                return dialect switch
                {
                    TargetSqlDialect.SqlServer => new MaskedAggregateType(big ? Kind.BigInt : Kind.Integer),
                    TargetSqlDialect.PostgreSql => big ? Unconstrained : new MaskedAggregateType(Kind.BigInt),
                    TargetSqlDialect.Oracle => Unconstrained,
                    TargetSqlDialect.Databricks => new MaskedAggregateType(Kind.BigInt),
                    _ => MaskedAggregateType.Decimal(38, 0)
                };
            case Kind.Decimal:
                if (DropsDecimalArguments || type is not { Precision: { } p, Scale: { } s }) return Unconstrained;
                return MaskedAggregateType.Decimal(dialect == TargetSqlDialect.Databricks ? Math.Min(38, p + 10) : 38, s);
            case Kind.Real when dialect == TargetSqlDialect.PostgreSql:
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
                    : dialect == TargetSqlDialect.SqlServer ? new MaskedAggregateType(type.Kind == Kind.BigInt ? Kind.BigInt : Kind.Integer)
                    : new MaskedAggregateType(Kind.Double);
            case Kind.Decimal:
                if (DropsDecimalArguments || type is not { Precision: { } p, Scale: { } s }) return Unconstrained;
                return dialect switch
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
    private MaskedAggregateDerivedType Arithmetic(BinaryExpression root, MaskedAggregateScope scope)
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
            (dialect == TargetSqlDialect.DuckDb || (dialect == TargetSqlDialect.Databricks && integers)))
        {
            return new MaskedAggregateType(Kind.Double);   // the operator the generator emits here is a float division
        }

        if (DropsDecimalArguments && (!integers || dialect == TargetSqlDialect.Oracle)) return Unconstrained;
        if (integers) return new MaskedAggregateType(a.Kind == Kind.BigInt || b.Kind == Kind.BigInt ? Kind.BigInt : Kind.Integer);

        int sa = AsDecimal(a).Scale ?? 0, sb = AsDecimal(b).Scale ?? 0;
        return MaskedAggregateType.Decimal(38, Math.Min(38, operation.Operator switch
        {
            BinaryOperator.Multiply => sa + sb,
            BinaryOperator.Divide => Math.Max(6, sa),
            _ => Math.Max(sa, sb)
        }));
    }

    private MaskedAggregateDerivedType CommonOf(IEnumerable<Expression> branches, MaskedAggregateScope scope) =>
        branches.Select(b => Derive(b, scope)).Aggregate(MaskedAggregateDerivedType.Neutral, Common);

    /// <summary>The type two branches share; neutral branches do not count, and unrelated types have none.</summary>
    private MaskedAggregateDerivedType Common(MaskedAggregateDerivedType left, MaskedAggregateDerivedType right)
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

    private sealed class ReferenceComparer : IEqualityComparer<OutputKey>
    {
        public bool Equals(OutputKey x, OutputKey y) =>
            ReferenceEquals(x.Query, y.Query) && ReferenceEquals(x.Ctes, y.Ctes) && ReferenceEquals(x.Parent, y.Parent);

        public int GetHashCode(OutputKey key) => HashCode.Combine(
            RuntimeHelpers.GetHashCode(key.Query),
            key.Ctes is null ? 0 : RuntimeHelpers.GetHashCode(key.Ctes),
            key.Parent is null ? 0 : RuntimeHelpers.GetHashCode(key.Parent));
    }
}
