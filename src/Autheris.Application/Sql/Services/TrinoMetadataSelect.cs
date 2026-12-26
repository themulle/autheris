namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Threading;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// A <c>SELECT</c> over one metadata relation (or none), read from the engine's syntax tree and evaluated in memory on the rows the caller
/// may see. It covers what the tested Trino clients send: columns, constants, <c>upper</c> of a column and the session functions in the
/// select list, filters that compare a column with constants, <c>ORDER BY</c> on columns and <c>LIMIT</c>. Everything else is refused, so
/// no expression can build a new text or nest. String comparison and <c>LIKE</c> ignore case, because catalog names keep the spelling of
/// their source.
/// </summary>
internal sealed class TrinoMetadataSelect
{
    private const int MaxOutputs = 64;
    private const string Text = "varchar";
    private const string Unknown = "unknown";

    private readonly TrinoMetadataRelation? _relation;
    private readonly string? _alias;
    private readonly IReadOnlyDictionary<string, object?> _parameters;
    private readonly TrinoSession _session;
    private readonly List<(string Name, Operand Value)> _outputs = [];
    private readonly List<(Operand Key, bool Descending, bool NullsFirst)> _order = [];
    private readonly Dictionary<int, HashSet<string>> _keys = [];
    private Func<object?[], bool?>? _where;
    private int? _distinctColumn;
    private long? _limit;

    private TrinoMetadataSelect(
        TrinoMetadataRelation? relation, string? alias, IReadOnlyDictionary<string, object?> parameters, TrinoSession session)
    {
        _relation = relation;
        _alias = alias;
        _parameters = parameters;
        _session = session;
    }

    /// <summary>A column of the relation, or a constant when <paramref name="Column"/> is negative.</summary>
    private sealed record Operand(string Type, object? Value = null, int Column = -1, bool Upper = false)
    {
        public object? Get(object?[] row) => Column < 0 ? Value : Upper ? (row[Column] as string)?.ToUpperInvariant() : row[Column];
    }

    public IReadOnlyList<SqlResultColumn> Columns =>
        SqlResultColumns.MakeUnique([.. _outputs.Select(static o => (string?)o.Name)])
            .Select((name, i) => new SqlResultColumn(name, null, DataTypeName: _outputs[i].Value.Type == Unknown ? Text : _outputs[i].Value.Type))
            .ToList();

    /// <exception cref="NotSupportedException">The statement is outside the supported shape.</exception>
    public static TrinoMetadataSelect Compile(
        SelectStatement statement, TrinoMetadataRelation? relation, IReadOnlyDictionary<string, object?> parameters, TrinoSession session)
    {
        if (statement is not { With: null, Body: QuerySpecification { Distinct: false, GroupBy: null, Having: null } body } ||
            body.From is not (null or NamedTableSource) ||
            statement.Pagination is { WithTies: true } or { Offset: not null })
        {
            throw TrinoJdbcMetadataShapes.NotSupported();
        }

        var select = new TrinoMetadataSelect(relation, (body.From as NamedTableSource)?.Alias?.Value, parameters, session);
        select.AddOutputs(body.Projections);
        if (body.Where is { } where)
        {
            select._where = select.Filter(where);
            select.CollectKeys(where);
        }

        foreach (var element in statement.OrderBy?.Elements ?? [])
        {
            select.AddOrder(element);
        }

        // a parameter was replaced by its number before the statement was parsed
        select._limit = statement.Pagination?.Limit switch
        {
            null => null,
            LiteralExpression { Value: long and >= 0 and var count } => count,
            _ => throw TrinoJdbcMetadataShapes.NotSupported()
        };
        return select;
    }

    /// <summary>Every row and column of a relation.</summary>
    public static TrinoMetadataSelect All(TrinoMetadataRelation relation)
    {
        var select = new TrinoMetadataSelect(relation, null, new Dictionary<string, object?>(), TrinoSession.Empty);
        select.AddOutputs([new WildcardSelectItem((SqlQualifiedName?)null)]);
        return select;
    }

    /// <summary>One column of a relation as a listing: distinct, ordered and optionally limited to a pattern (the <c>SHOW</c> statements).</summary>
    public static TrinoMetadataSelect Listing(
        TrinoMetadataRelation relation, int column, string outputName, TrinoLikePattern? like, params (int Column, string? Value)[] filters)
    {
        var select = new TrinoMetadataSelect(relation, null, new Dictionary<string, object?>(), TrinoSession.Empty) { _distinctColumn = column };
        select._outputs.Add((outputName, select.Column(column)));
        select._order.Add((select.Column(column), false, false));
        foreach (var (index, expected) in filters)
        {
            if (expected is not null)
            {
                select._keys[index] = new HashSet<string>([expected], StringComparer.OrdinalIgnoreCase);
            }
        }

        select._where = row =>
            select._keys.All(k => row[k.Key] is string cell && k.Value.Contains(cell)) &&
            (like is null || (row[column] is string text && like.IsMatch(text)));
        return select;
    }

    /// <summary>The names a column can have according to the filter (equality and <c>IN</c> joined by AND), or null when it is not limited.</summary>
    public IReadOnlySet<string>? KeysOf(int column) => _keys.GetValueOrDefault(column);

    /// <summary>The result rows, at most one more than <paramref name="rowLimit"/>, so the caller can tell a cut result.</summary>
    /// <exception cref="TrinoSqlEngine.Ast.Capabilities.SqlLimitExceededException">The collected rows are larger than the byte budget of a buffered result.</exception>
    public List<object?[]> Apply(IEnumerable<object?[]> rows, int? rowLimit, CancellationToken ct = default)
    {
        rows = rows.Where(row =>
        {
            ct.ThrowIfCancellationRequested();
            return _where is null || _where(row) is true;
        });
        rows = _distinctColumn is { } distinct ? rows.DistinctBy(row => row[distinct] as string, StringComparer.OrdinalIgnoreCase) : rows;
        rows = _order.Count > 0 ? rows.Order(Comparer<object?[]>.Create(CompareRows)) : rows;

        var held = 0L;
        var result = new List<object?[]>();
        foreach (var row in rows.Take((int)Math.Min(Math.Min(_limit ?? int.MaxValue, rowLimit is { } cap ? cap + 1L : int.MaxValue), int.MaxValue)))
        {
            ct.ThrowIfCancellationRequested();
            ResultByteBudget.BufferedDefault.ChargeRowOverhead(_outputs.Count, ref held);
            var values = new object?[_outputs.Count];
            for (var i = 0; i < values.Length; i++)
            {
                values[i] = ResultByteBudget.BufferedDefault.AccountValue(Coerce(_outputs[i].Value.Get(row), _outputs[i].Value.Type), ref held);
            }

            result.Add(values);
        }

        return result;
    }

    private int CompareRows(object?[]? left, object?[]? right)
    {
        foreach (var (key, descending, nullsFirst) in _order)
        {
            var (a, b) = (key.Get(left!), key.Get(right!));
            if (a is null || b is null)
            {
                if ((a is null) != (b is null))
                {
                    return (a is null) == nullsFirst ? -1 : 1;
                }

                continue;
            }

            var order = CompareValues(a, b);
            if (order != 0)
            {
                return descending ? -order : order;
            }
        }

        return 0;
    }

    private void AddOutputs(IReadOnlyList<SelectItem> items)
    {
        foreach (var item in items)
        {
            if (item is WildcardSelectItem wildcard)
            {
                Require(_relation is not null && (wildcard.Qualifier is null || Qualifies(wildcard.Qualifier.Parts)));
                for (var i = 0; i < _relation!.Columns.Length; i++)
                {
                    if (!_relation.Columns[i].Hidden)
                    {
                        _outputs.Add((_relation.Columns[i].Name, Column(i)));
                    }
                }
            }
            else if (item is ColumnSelectItem single)
            {
                var value = single.Expression is FunctionCallExpression call ? Function(call) : OperandOf(single.Expression);
                var name = single.Alias?.Value
                    ?? (single.Expression is ColumnReference reference ? reference.Name.Parts[^1].Value : "_col" + _outputs.Count.ToString(CultureInfo.InvariantCulture));
                _outputs.Add((name, value));
            }

            Require(_outputs.Count <= MaxOutputs);
        }
    }

    private void AddOrder(OrderByElement element)
    {
        Require(_order.Count < (_relation?.Columns.Length ?? _outputs.Count));
        Operand value;
        if (element.Expression is LiteralExpression { Type: LiteralType.Integer, Value: long position })
        {
            Require(position >= 1 && position <= _outputs.Count);
            value = _outputs[(int)position - 1].Value;
        }
        else
        {
            Require(element.Expression is ColumnReference);
            var parts = ((ColumnReference)element.Expression).Name.Parts;
            value = parts.Count == 1 && _outputs.Find(o => Same(o.Name, parts[0].Value)) is { Value: { } output } ? output : Reference(parts);
        }

        _order.Add((value, element.Direction == SortDirection.Descending, element.NullOrder == NullOrdering.First));
    }

    /// <summary>Records the equality and IN filters of the AND chain on the name columns, so fewer objects are read and decided.</summary>
    private void CollectKeys(Expression where)
    {
        foreach (var term in Chain(where, BinaryOperator.And))
        {
            var (operand, items) = term switch
            {
                BinaryExpression { Operator: BinaryOperator.Equal, Left: ColumnReference } e => (e.Left, [e.Right]),
                BinaryExpression { Operator: BinaryOperator.Equal, Right: ColumnReference } e => (e.Right, [e.Left]),
                InListExpression { IsNotIn: false, Operand: ColumnReference } list => (list.Operand, list.Items),
                _ => (null, (IReadOnlyList<Expression>)[])
            };
            var values = items.Select(OperandOf).ToList();
            if (operand is null || !values.TrueForAll(static v => v is { Column: < 0, Type: Text or Unknown }))
            {
                continue;
            }

            var column = OperandOf(operand).Column;
            var names = values.Select(static v => v.Value).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (_keys.TryGetValue(column, out var known))
            {
                known.IntersectWith(names);
            }
            else
            {
                _keys[column] = names;
            }
        }
    }

    /// <summary>The terms of a left-deep chain of one operator, without recursion.</summary>
    private static List<Expression> Chain(Expression expression, BinaryOperator op)
    {
        var terms = new List<Expression>();
        while (expression is BinaryExpression binary && binary.Operator == op)
        {
            terms.Add(binary.Right);
            expression = binary.Left;
        }

        terms.Add(expression);
        terms.Reverse();
        return terms;
    }

    /// <summary>A condition. It nests only through NOT and parentheses, whose levels the caller has limited.</summary>
    private Func<object?[], bool?> Filter(Expression expression)
    {
        switch (expression)
        {
            case LiteralExpression { Value: null or bool } literal:
                return _ => (bool?)literal.Value;
            case BinaryExpression { Operator: BinaryOperator.And or BinaryOperator.Or } logical:
                return Logical([.. Chain(logical, logical.Operator).Select(Filter)], decisive: logical.Operator == BinaryOperator.Or);
            case UnaryExpression { Operator: UnaryOperator.Not } not:
                return Negate(Filter(not.Operand), true);
            case UnaryExpression { Operator: UnaryOperator.IsNull or UnaryOperator.IsNotNull } isNull:
                var tested = OperandOf(isNull.Operand);
                return row => tested.Get(row) is null == (isNull.Operator == UnaryOperator.IsNull);
            case BinaryExpression { Operator: >= BinaryOperator.Equal and <= BinaryOperator.GreaterThanOrEqual } comparison:
                return Comparison(comparison.Operator, OperandOf(comparison.Left), OperandOf(comparison.Right));
            case InListExpression list:
                var operand = OperandOf(list.Operand);
                var items = list.Items.Select(OperandOf).ToArray();
                if (operand.Type == Text && Array.TrueForAll(items, static i => i is { Column: < 0, Value: string }))
                {
                    // a list of names or numbers, which may be thousands: one lookup per row instead of one comparison per item
                    var names = items.Select(static i => (string)i.Value!).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    return Negate(row => operand.Get(row) is string value ? names.Contains(value) : null, list.IsNotIn);
                }

                if (operand.Type is "integer" or "bigint" && Array.TrueForAll(items, static i => i is { Column: < 0, Value: int or long }))
                {
                    var numbers = items.Select(static i => Convert.ToInt64(i.Value, CultureInfo.InvariantCulture)).ToHashSet();
                    return Negate(row => operand.Get(row) is { } value ? numbers.Contains(Convert.ToInt64(value, CultureInfo.InvariantCulture)) : null, list.IsNotIn);
                }

                return Negate(Logical([.. items.Select(i => Comparison(BinaryOperator.Equal, operand, i))], decisive: true), list.IsNotIn);
            case LikeExpression like:
                var (text, pattern, escape) = (OperandOf(like.Operand), OperandOf(like.Pattern), like.Escape is null ? null : OperandOf(like.Escape));
                Require(text.Type == Text && pattern is { Column: < 0, Value: string } && escape is null or { Column: < 0, Value: string { Length: 1 } });
                var compiled = TrinoLikePattern.Compile((string)pattern.Value!, (escape?.Value as string)?[0]);
                return Negate(row => text.Get(row) is string value ? compiled.IsMatch(value) : null, like.IsNotLike);
            default:
                throw TrinoJdbcMetadataShapes.NotSupported();
        }
    }

    /// <summary>AND (<paramref name="decisive"/> false) or OR (true) of conditions; a null decides nothing.</summary>
    private static Func<object?[], bool?> Logical(Func<object?[], bool?>[] terms, bool decisive) => row =>
    {
        bool? result = !decisive;
        foreach (var term in terms)
        {
            var value = term(row);
            if (value == decisive)
            {
                return decisive;
            }

            result = value is null ? null : result;
        }

        return result;
    };

    private static Func<object?[], bool?> Negate(Func<object?[], bool?> value, bool negate) => negate ? row => !value(row) : value;

    private static Func<object?[], bool?> Comparison(BinaryOperator op, Operand left, Operand right)
    {
        Require(left.Type == Unknown || right.Type == Unknown || left.Type == right.Type || (IsNumber(left.Type) && IsNumber(right.Type)));
        return row =>
        {
            if (left.Get(row) is not { } a || right.Get(row) is not { } b)
            {
                return null;
            }

            var order = CompareValues(a, b);
            return op switch
            {
                BinaryOperator.Equal => order == 0,
                BinaryOperator.NotEqual => order != 0,
                BinaryOperator.LessThan => order < 0,
                BinaryOperator.LessThanOrEqual => order <= 0,
                BinaryOperator.GreaterThan => order > 0,
                _ => order >= 0
            };
        };
    }

    /// <summary>A column, a literal, a bound value or a typed NULL (<c>CAST(NULL AS varchar)</c>, the way the JDBC driver writes an empty column).</summary>
    private Operand OperandOf(Expression expression)
    {
        switch (expression)
        {
            case ColumnReference reference:
                return Reference(reference.Name.Parts);
            case ParameterReference parameter:
                Require(_parameters.TryGetValue(parameter.Name, out var bound));
                return Constant(bound);
            case LiteralExpression literal:
                return Constant(literal.Value is long and >= int.MinValue and <= int.MaxValue ? Convert.ToInt32(literal.Value, CultureInfo.InvariantCulture) : literal.Value);
            case CastExpression { Operand: LiteralExpression { Value: null } } cast:
                return new Operand(TrinoJdbcMetadataShapes.TrinoType(cast.TargetType).Name);
            default:
                throw TrinoJdbcMetadataShapes.NotSupported();
        }
    }

    private static Operand Constant(object? value) => new(
        value switch
        {
            null => Unknown,
            string => Text,
            bool => "boolean",
            int => "integer",
            long => "bigint",
            decimal => "decimal",
            double => "double",
            _ => throw TrinoJdbcMetadataShapes.NotSupported()
        },
        value);

    /// <summary>The functions the clients call: <c>version()</c>, the session functions and <c>upper</c> of a column.</summary>
    private Operand Function(FunctionCallExpression call)
    {
        Require(call is { Distinct: false, IsStar: false, Window: null, Filter: null, OrderWithin: null, Name.Parts.Count: 1 });
        return (call.Name.Parts[0].Value.ToLowerInvariant(), call.Arguments.Count) switch
        {
            ("version", 0) => new Operand(Text, TrinoSession.GatewayVersion),
            (TrinoStatementResolver.SessionFunctionPrefix + "current_user", 0) => new Operand(Text, _session.User),
            (TrinoStatementResolver.SessionFunctionPrefix + "current_catalog", 0) => new Operand(Text, _session.Catalog),
            (TrinoStatementResolver.SessionFunctionPrefix + "current_schema", 0) => new Operand(Text, _session.Schema),
            ("upper", 1) when call.Arguments[0] is ColumnReference reference && Reference(reference.Name.Parts) is { Type: Text } column => column with { Upper = true },
            _ => throw TrinoJdbcMetadataShapes.NotSupported()
        };
    }

    private Operand Reference(IReadOnlyList<SqlIdentifier> parts)
    {
        var index = _relation?.IndexOf(parts[^1].Value) ?? -1;
        Require(index >= 0 && (parts.Count == 1 || Qualifies([.. parts.Take(parts.Count - 1)])));
        return Column(index);
    }

    /// <summary>Whether a column qualifier names the relation: its alias, or without an alias the end of its qualified name.</summary>
    private bool Qualifies(IReadOnlyList<SqlIdentifier> qualifier) =>
        _alias is not null
            ? qualifier.Count == 1 && Same(qualifier[0].Value, _alias)
            : Same(qualifier[^1].Value, _relation!.Name) && (qualifier.Count == 1 || Same(qualifier[^2].Value, _relation.Schema));

    private Operand Column(int index) => new(_relation!.Columns[index].Type, Column: index);

    private static bool IsNumber(string type) =>
        type is "bigint" or "integer" or "smallint" or "tinyint" or "double" || type.StartsWith("decimal", StringComparison.Ordinal);

    private static int CompareValues(object left, object right) => (left, right) switch
    {
        (string a, string b) => string.Compare(a, b, StringComparison.OrdinalIgnoreCase),
        (bool a, bool b) => a.CompareTo(b),
        (double, _) or (_, double) => Convert.ToDouble(left, CultureInfo.InvariantCulture).CompareTo(Convert.ToDouble(right, CultureInfo.InvariantCulture)),
        _ => Convert.ToDecimal(left, CultureInfo.InvariantCulture).CompareTo(Convert.ToDecimal(right, CultureInfo.InvariantCulture))
    };

    /// <summary>The value in the CLR type its column type is announced with.</summary>
    private static object? Coerce(object? value, string type) => (value, type) switch
    {
        (null, _) => null,
        (not long, "bigint") => Convert.ToInt64(value, CultureInfo.InvariantCulture),
        (not int, "integer") => Convert.ToInt32(value, CultureInfo.InvariantCulture),
        _ => value
    };

    private static bool Same(string left, string right) => string.Equals(left, right, StringComparison.OrdinalIgnoreCase);

    private static void Require([DoesNotReturnIf(false)] bool supported)
    {
        if (!supported)
        {
            throw TrinoJdbcMetadataShapes.NotSupported();
        }
    }
}
