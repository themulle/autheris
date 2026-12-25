namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Linq;
using System.Threading;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// A <c>SELECT</c> over one metadata relation (or none), compiled from the engine's syntax tree and evaluated in memory on the rows the
/// caller may see. It covers what Trino clients send: a select list with aliases and simple functions, <c>DISTINCT</c>, a filter, an order
/// and a row range. Joins, subqueries, grouping, aggregates and every other construct are refused. String comparison and <c>LIKE</c> ignore
/// case, because catalog names keep the spelling of their source.
/// </summary>
internal sealed class TrinoMetadataSelect
{
    /// <summary>Levels of parentheses, NOT and calls in an expression. The compilation and the evaluation use one stack frame group per level.</summary>
    internal const int MaxDepth = 32;

    private const int MaxOutputs = 256;
    private const string Text = "varchar";
    private const string Flag = "boolean";
    private const string Unknown = "unknown";

    private readonly TrinoMetadataRelation? _relation;
    private readonly string? _alias;
    private readonly IReadOnlyDictionary<string, object?> _parameters;
    private readonly TrinoSession _session;
    private readonly List<(string Name, Compiled Value)> _outputs = [];
    private readonly List<(Func<object?[], object?> Key, bool Descending, bool NullsFirst)> _order = [];
    private readonly Dictionary<int, HashSet<string>> _keys = [];
    private Func<object?[], object?>? _where;
    private StringComparer? _distinct;
    private long _offset;
    private long? _limit;

    private TrinoMetadataSelect(
        TrinoMetadataRelation? relation, string? alias, IReadOnlyDictionary<string, object?> parameters, TrinoSession session)
    {
        _relation = relation;
        _alias = alias;
        _parameters = parameters;
        _session = session;
    }

    /// <summary>A compiled expression: its Trino type, its value for a row and whether it is the same for every row.</summary>
    private sealed record Compiled(string Type, Func<object?[], object?> Get, bool Constant = false, int Column = -1);

    public IReadOnlyList<SqlResultColumn> Columns =>
        SqlResultColumns.MakeUnique([.. _outputs.Select(static o => (string?)o.Name)])
            .Select((name, i) => new SqlResultColumn(name, null, DataTypeName: _outputs[i].Value.Type == Unknown ? Text : _outputs[i].Value.Type))
            .ToList();

    /// <exception cref="NotSupportedException">The statement is outside the supported shape.</exception>
    public static TrinoMetadataSelect Compile(
        SelectStatement statement, TrinoMetadataRelation? relation, IReadOnlyDictionary<string, object?> parameters, TrinoSession session)
    {
        if (statement is not { With: null, Body: QuerySpecification { GroupBy: null, Having: null } body } ||
            body.From is not (null or NamedTableSource) ||
            statement.Pagination is { WithTies: true })
        {
            throw TrinoJdbcMetadataShapes.NotSupported();
        }

        var select = new TrinoMetadataSelect(relation, (body.From as NamedTableSource)?.Alias?.Value, parameters, session);
        select.AddOutputs(body.Projections);
        select._distinct = body.Distinct ? StringComparer.Ordinal : null;
        if (body.Where is { } where)
        {
            var filter = select.Of(where, 0);
            Require(filter.Type is Flag or Unknown);
            select._where = filter.Get;
            select.CollectKeys(where);
        }

        foreach (var element in statement.OrderBy?.Elements ?? [])
        {
            select.AddOrder(element);
        }

        select._offset = RowCount(statement.Pagination?.Offset) ?? 0;
        select._limit = RowCount(statement.Pagination?.Limit);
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
        var select = new TrinoMetadataSelect(relation, null, new Dictionary<string, object?>(), TrinoSession.Empty) { _distinct = StringComparer.OrdinalIgnoreCase };
        var value = select.Column(column);
        select._outputs.Add((outputName, value));
        select._order.Add((value.Get, false, false));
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
    /// <param name="ct">Checked for every row, because the filter is the client's.</param>
    public List<object?[]> Apply(IEnumerable<object?[]> rows, int? rowLimit, CancellationToken ct = default)
    {
        rows = rows.Select(row =>
        {
            ct.ThrowIfCancellationRequested();
            return row;
        });
        if (_where is { } where)
        {
            rows = rows.Where(row => where(row) is true);
        }

        if (_order.Count > 0)
        {
            rows = rows.Order(Comparer<object?[]>.Create(CompareRows));
        }

        var projected = rows.Select(row => _outputs.Select(o => Coerce(o.Value.Get(row), o.Value.Type)).ToArray());
        if (_distinct is not null)
        {
            projected = projected.DistinctBy(static row => string.Join('\u0001', row.Select(static v => v is null ? "\u0002" : Convert.ToString(v, CultureInfo.InvariantCulture))),
                _distinct);
        }

        var take = Math.Min(_limit ?? long.MaxValue, rowLimit is { } cap ? cap + 1L : long.MaxValue);
        return projected.Skip((int)Math.Min(_offset, int.MaxValue)).Take((int)Math.Min(take, int.MaxValue)).ToList();
    }

    private int CompareRows(object?[]? left, object?[]? right)
    {
        foreach (var (key, descending, nullsFirst) in _order)
        {
            var (a, b) = (key(left!), key(right!));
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
                var value = Of(single.Expression, 0);
                var name = single.Alias?.Value
                    ?? (value.Column >= 0 && single.Expression is ColumnReference reference
                        ? reference.Name.Parts[^1].Value
                        : "_col" + _outputs.Count.ToString(CultureInfo.InvariantCulture));
                _outputs.Add((name, value));
            }

            Require(_outputs.Count <= MaxOutputs);
        }
    }

    private void AddOrder(OrderByElement element)
    {
        Require(_order.Count < (_relation?.Columns.Length ?? _outputs.Count));
        Compiled value;
        if (element.Expression is LiteralExpression { Type: LiteralType.Integer, Value: long position })
        {
            Require(position >= 1 && position <= _outputs.Count);
            value = _outputs[(int)position - 1].Value;
        }
        else if (element.Expression is ColumnReference { Name.Parts: { Count: 1 } parts } &&
                 _outputs.Find(o => Same(o.Name, parts[0].Value)) is { Value: { } output })
        {
            value = output;
        }
        else
        {
            value = Of(element.Expression, 0);
            Require(_distinct is null || _outputs.Exists(o => o.Value.Column >= 0 && o.Value.Column == value.Column));
        }

        _order.Add((value.Get, element.Direction == SortDirection.Descending, element.NullOrder == NullOrdering.First));
    }

    /// <summary>Records the equality and IN filters of the AND chain on the name columns, so fewer objects are read and decided.</summary>
    private void CollectKeys(Expression where)
    {
        foreach (var term in Chain(where, BinaryOperator.And))
        {
            var (operand, items) = Unwrap(term) switch
            {
                BinaryExpression { Operator: BinaryOperator.Equal } e when Unwrap(e.Left) is ColumnReference => (e.Left, [e.Right]),
                BinaryExpression { Operator: BinaryOperator.Equal } e => (e.Right, [e.Left]),
                InListExpression { IsNotIn: false } list => (list.Operand, list.Items),
                _ => (null, (IReadOnlyList<Expression>)[])
            };
            if (operand is null || Of(operand, 0) is not { Column: >= 0 } column)
            {
                continue;
            }

            var values = items.Select(i => Of(i, 0)).ToList();
            if (values.TrueForAll(static v => v.Constant && v.Type is Text or Unknown))
            {
                var names = values.Select(static v => v.Get([])).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (_keys.TryGetValue(column.Column, out var known))
                {
                    known.IntersectWith(names);
                }
                else
                {
                    _keys[column.Column] = names;
                }
            }
        }
    }

    private static Expression Unwrap(Expression expression)
    {
        while (expression is ParenthesizedExpression parenthesized)
        {
            expression = parenthesized.Expression;
        }

        return expression;
    }

    /// <summary>The terms of a left-deep chain of one operator, without recursion.</summary>
    private static List<Expression> Chain(Expression expression, BinaryOperator op)
    {
        var terms = new List<Expression>();
        while (Unwrap(expression) is BinaryExpression binary && binary.Operator == op)
        {
            terms.Add(binary.Right);
            expression = binary.Left;
        }

        terms.Add(expression);
        terms.Reverse();
        return terms;
    }

    private Compiled Of(Expression expression, int depth)
    {
        Require(depth <= MaxDepth);
        if (expression is ParenthesizedExpression or UnaryExpression { Operator: UnaryOperator.Not or UnaryOperator.Negate }
            or CaseExpression or CastExpression or TrimExpression or FunctionCallExpression)
        {
            depth++;   // the operands of every other expression nest only through one of these
        }

        switch (expression)
        {
            case ParenthesizedExpression parenthesized:
                return Of(parenthesized.Expression, depth);
            case ParameterReference parameter:
                Require(_parameters.TryGetValue(parameter.Name, out var bound));
                return Constant(bound);
            case ColumnReference reference:
                return Reference(reference.Name.Parts);
            case LiteralExpression literal:
                return Constant(literal.Value is long and >= int.MinValue and <= int.MaxValue ? Convert.ToInt32(literal.Value, CultureInfo.InvariantCulture) : literal.Value);
            case BinaryExpression { Operator: BinaryOperator.And or BinaryOperator.Or } logical:
                return Logical(logical, depth);
            case BinaryExpression { Operator: BinaryOperator.Concat }:
                return Concat(Chain(expression, BinaryOperator.Concat).Select(e => Of(e, depth)).ToList());
            case BinaryExpression { Operator: >= BinaryOperator.Equal and <= BinaryOperator.GreaterThanOrEqual } comparison:
                return Comparison(comparison.Operator, Of(comparison.Left, depth), Of(comparison.Right, depth));
            case UnaryExpression unary:
                return Unary(unary.Operator, Of(unary.Operand, depth));
            case BetweenExpression between:
                var operand = Of(between.Operand, depth);
                var low = Comparison(BinaryOperator.GreaterThanOrEqual, operand, Of(between.Lower, depth));
                var high = Comparison(BinaryOperator.LessThanOrEqual, operand, Of(between.Upper, depth));
                return Negate(new Compiled(Flag, row => And(low.Get(row), high.Get(row)), low.Constant && high.Constant), between.IsNotBetween);
            case InListExpression list:
                return InList(list, depth);
            case LikeExpression like:
                return Like(like, depth);
            case CaseExpression choice:
                return Case(choice, depth);
            case CastExpression cast:
                return Cast(Of(cast.Operand, depth), cast.TargetType);
            case TrimExpression { Characters: null } trim:
                var source = Of(trim.Source, depth);
                return OnText([source], v => trim.Specification switch
                {
                    TrimSpecification.Leading => v[0].TrimStart(' '),
                    TrimSpecification.Trailing => v[0].TrimEnd(' '),
                    _ => v[0].Trim(' ')
                });
            case FunctionCallExpression { Distinct: false, IsStar: false, Window: null, Filter: null, OrderWithin: null } call:
                return Function(call.Name, call.Arguments.Select(a => Of(a, depth)).ToList());
            default:
                throw TrinoJdbcMetadataShapes.NotSupported();
        }
    }

    private Compiled Reference(IReadOnlyList<SqlIdentifier> parts)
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

    private Compiled Column(int index) => new(_relation!.Columns[index].Type, row => row[index], Column: index);

    private static Compiled Constant(object? value) => new(
        value switch
        {
            null => Unknown,
            string => Text,
            bool => Flag,
            int => "integer",
            long => "bigint",
            decimal => "decimal",
            double => "double",
            _ => throw TrinoJdbcMetadataShapes.NotSupported()
        },
        _ => value,
        Constant: true);

    private Compiled Logical(BinaryExpression expression, int depth)
    {
        var terms = Chain(expression, expression.Operator).Select(e => Of(e, depth)).ToArray();
        Require(Array.TrueForAll(terms, static t => t.Type is Flag or Unknown));
        var decisive = expression.Operator == BinaryOperator.Or;
        return new Compiled(Flag, row =>
        {
            object? result = !decisive;
            foreach (var term in terms)
            {
                var value = term.Get(row);
                if (value is bool known && known == decisive)
                {
                    return decisive;
                }

                result = value is null ? null : result;
            }

            return result;
        }, Array.TrueForAll(terms, static t => t.Constant));
    }

    private static object? And(object? left, object? right) =>
        left is false || right is false ? false : left is null || right is null ? null : true;

    private static Compiled Negate(Compiled value, bool negate) =>
        negate ? value with { Get = row => value.Get(row) is bool b ? !b : null } : value;

    private static Compiled Comparison(BinaryOperator op, Compiled left, Compiled right)
    {
        RequireComparable(left, right);
        return new Compiled(Flag, row =>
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
        }, left.Constant && right.Constant);
    }

    private static Compiled Unary(UnaryOperator op, Compiled operand)
    {
        switch (op)
        {
            case UnaryOperator.IsNull or UnaryOperator.IsNotNull:
                return new Compiled(Flag, row => (operand.Get(row) is null) == (op == UnaryOperator.IsNull), operand.Constant);
            case UnaryOperator.Not:
                Require(operand.Type is Flag or Unknown);
                return Negate(operand, true);
            default:
                Require(IsNumber(operand.Type) && operand.Constant);
                return Constant(operand.Get([]) switch { int i => -i, long l => -l, decimal d => -d, double f => (object)-f, var other => other });
        }
    }

    private Compiled InList(InListExpression list, int depth)
    {
        var operand = Of(list.Operand, depth);
        var items = list.Items.Select(i => Of(i, depth)).ToArray();
        foreach (var item in items)
        {
            RequireComparable(operand, item);
        }

        if (operand.Type == Text && Array.TrueForAll(items, static i => i is { Constant: true, Type: Text }))
        {
            var names = items.Select(static i => (string)i.Get([])!).ToHashSet(StringComparer.OrdinalIgnoreCase);
            return Negate(new Compiled(Flag, row => operand.Get(row) is string text ? names.Contains(text) : null), list.IsNotIn);
        }

        return Negate(new Compiled(Flag, row =>
        {
            if (operand.Get(row) is not { } value)
            {
                return null;
            }

            object? result = false;
            foreach (var item in items)
            {
                var candidate = item.Get(row);
                if (candidate is not null && CompareValues(value, candidate) == 0)
                {
                    return true;
                }

                result = candidate is null ? null : result;
            }

            return result;
        }), list.IsNotIn);
    }

    private Compiled Like(LikeExpression like, int depth)
    {
        var operand = Of(like.Operand, depth);
        var pattern = Of(like.Pattern, depth);
        var escape = like.Escape is null ? null : Of(like.Escape, depth);
        Require(operand.Type is Text or Unknown && pattern.Constant && escape is not { Constant: false });
        if (pattern.Get([]) is null)
        {
            return new Compiled(Flag, static _ => null);
        }

        var escapeText = escape?.Get([]) as string;
        Require(pattern.Type == Text && (escape is null || escapeText is { Length: 1 }));
        var compiled = TrinoLikePattern.Compile((string)pattern.Get([])!, escapeText?[0]);
        return Negate(new Compiled(Flag, row => operand.Get(row) is string text ? compiled.IsMatch(text) : null), like.IsNotLike);
    }

    private Compiled Case(CaseExpression choice, int depth)
    {
        var operand = choice.Operand is null ? null : Of(choice.Operand, depth);
        var branches = choice.WhenClauses.Select(w =>
        {
            var condition = Of(w.Condition, depth);
            return (Test: operand is null ? condition : Comparison(BinaryOperator.Equal, operand, condition), Result: Of(w.Result, depth));
        }).ToArray();
        Require(Array.TrueForAll(branches, static b => b.Test.Type is Flag or Unknown));
        var otherwise = choice.ElseResult is null ? Constant(null) : Of(choice.ElseResult, depth);
        return new Compiled(CommonType([.. branches.Select(static b => b.Result), otherwise]), row =>
        {
            foreach (var (test, result) in branches)
            {
                if (test.Get(row) is true)
                {
                    return result.Get(row);
                }
            }

            return otherwise.Get(row);
        });
    }

    /// <summary>A cast of NULL to any type, and casts between text, whole numbers and boolean.</summary>
    private static Compiled Cast(Compiled operand, string target)
    {
        var type = TrinoJdbcMetadataShapes.TrinoType(target).Name;
        if (operand is { Constant: true, Type: Unknown })
        {
            return new Compiled(type, static _ => null, Constant: true);
        }

        Require(type is Text or "bigint" or "integer" && (operand.Type is Text || IsNumber(operand.Type) || operand.Type == Flag));
        return new Compiled(type, row => operand.Get(row) switch
        {
            null => null,
            bool flag when type == Text => flag ? "true" : "false",
            var value when type == Text => Convert.ToString(value, CultureInfo.InvariantCulture),
            string text => long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed) ? Coerce(parsed, type) : throw InvalidCast(type),
            var value => Coerce(value, type)
        }, operand.Constant);
    }

    private Compiled Function(SqlQualifiedName name, IReadOnlyList<Compiled> arguments)
    {
        Require(name.Parts.Count == 1);
        switch (name.Parts[0].Value.ToLowerInvariant(), arguments.Count)
        {
            case ("version", 0):
                return Constant(TrinoSession.GatewayVersion);
            case (TrinoStatementResolver.SessionFunctionPrefix + "current_user", 0):
                return new Compiled(Text, _ => _session.User, Constant: true);
            case (TrinoStatementResolver.SessionFunctionPrefix + "current_catalog", 0):
                return new Compiled(Text, _ => _session.Catalog, Constant: true);
            case (TrinoStatementResolver.SessionFunctionPrefix + "current_schema", 0):
                return new Compiled(Text, _ => _session.Schema, Constant: true);
            case ("upper", 1):
                return OnText(arguments, static v => v[0].ToUpperInvariant());
            case ("lower", 1):
                return OnText(arguments, static v => v[0].ToLowerInvariant());
            case ("trim", 1):
                return OnText(arguments, static v => v[0].Trim(' '));
            case ("replace", 3):
                return OnText(arguments, static v => v[1].Length == 0 ? v[0] : v[0].Replace(v[1], v[2], StringComparison.Ordinal));
            case ("concat", >= 2):
                return Concat(arguments);
            case ("length", 1):
                var text = OnText(arguments, static v => v[0]);
                return text with { Type = "bigint", Get = row => text.Get(row) is string value ? (long)value.Length : null };
            case ("coalesce", >= 1):
                return new Compiled(CommonType(arguments), row => arguments.Select(a => a.Get(row)).FirstOrDefault(static v => v is not null),
                    arguments.All(static a => a.Constant));
            case ("nullif", 2):
                RequireComparable(arguments[0], arguments[1]);
                return arguments[0] with
                {
                    Column = -1,
                    Get = row => arguments[0].Get(row) is { } value && arguments[1].Get(row) is { } other && CompareValues(value, other) == 0 ? null : arguments[0].Get(row)
                };
            default:
                throw TrinoJdbcMetadataShapes.NotSupported();
        }
    }

    private static Compiled Concat(IReadOnlyList<Compiled> parts) => OnText(parts, static v => string.Concat(v));

    /// <summary>A text function: null when any argument is null.</summary>
    private static Compiled OnText(IReadOnlyList<Compiled> arguments, Func<string[], string> apply)
    {
        Require(arguments.All(static a => a.Type is Text or Unknown));
        return new Compiled(Text, row =>
        {
            var values = new string[arguments.Count];
            for (var i = 0; i < values.Length; i++)
            {
                if (arguments[i].Get(row) is not string value)
                {
                    return null;
                }

                values[i] = value;
            }

            return apply(values);
        }, arguments.All(static a => a.Constant));
    }

    private static string CommonType(IReadOnlyList<Compiled> values)
    {
        var types = values.Select(static v => v.Type).Where(static t => t != Unknown).Distinct(StringComparer.Ordinal).ToList();
        Require(types.Count <= 1 || types.TrueForAll(static t => t is "integer" or "bigint"));
        return types.Count switch { 0 => Unknown, 1 => types[0], _ => "bigint" };
    }

    private static void RequireComparable(Compiled left, Compiled right) =>
        Require(left.Type == Unknown || right.Type == Unknown || left.Type == right.Type || (IsNumber(left.Type) && IsNumber(right.Type)));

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
        (long and (< int.MinValue or > int.MaxValue), "integer") => throw InvalidCast(type),
        (not int, "integer") => Convert.ToInt32(value, CultureInfo.InvariantCulture),
        _ => value
    };

    private static TrinoStatementException InvalidCast(string type) =>
        new("INVALID_CAST_ARGUMENT", $"A value cannot be cast to {type}.");

    /// <summary>The row count of OFFSET or LIMIT; a parameter was replaced by its number before the statement was parsed.</summary>
    private static long? RowCount(Expression? expression) => expression switch
    {
        null => null,
        LiteralExpression { Value: long and >= 0 and var count } => count,
        _ => throw TrinoJdbcMetadataShapes.NotSupported()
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
