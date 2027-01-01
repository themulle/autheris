namespace Autheris.Application.Services;

using Autheris.Domain.Common;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Domain.Model;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

/// <summary>
/// evaluates the typed<see cref="PolicyPredicate"/> of a row policy against in-memory rows with SQL three-valued logic
/// (a row passes only when the predicate is TRUE). No SQL text is read or parsed. The evaluator is deliberately small and fail closed:
/// a node it does not implement, a comparison between values of different kinds (no implicit coercion) or a value that has no
/// comparable form makes the whole predicate unenforceable, and every row is denied. The values of the predicate and of the row have the
/// catalog type of the column (<see cref="PolicyValueTypes"/>), so a date, a timestamp or a uuid compares as in the database. A row that
/// lacks a column the predicate reads, or whose value does not fit the type of the column, is denied individually.
/// </summary>
internal static class PolicyPredicateRowEvaluator
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    /// <summary>Returns the rows for which <paramref name="predicate"/> is TRUE; an unenforceable predicate yields no rows.</summary>
    public static List<IReadOnlyDictionary<string, object?>> Filter(
        List<IReadOnlyDictionary<string, object?>> rows,
        PolicyPredicate predicate,
        TableMetadata metadata) =>
        TryFilter(rows, predicate, metadata, out var kept) == RowPredicateOutcome.Enforceable ? kept : [];

    /// <summary>
    /// The in-memory backend of the predicate IR (the SQL backend is <c>PolicyPredicateRenderer</c>). Returns
    /// <see cref="RowPredicateOutcome.Unsupported"/> (and no rows) when the predicate contains a node this backend does not implement or compares a
    /// column with a constant of another type; no row is looked at then. A row that lacks a column the predicate reads, or holds a value there that
    /// cannot be compared, is dropped individually.
    /// </summary>
    public static RowPredicateOutcome TryFilter(
        List<IReadOnlyDictionary<string, object?>> rows,
        PolicyPredicate predicate,
        TableMetadata metadata,
        out List<IReadOnlyDictionary<string, object?>> kept) => TryFilter(rows, predicate, metadata, out kept, []);

    /// <param name="rows">The rows as the source returned them.</param>
    /// <param name="predicate">The row policy.</param>
    /// <param name="metadata">The catalog entry.</param>
    /// <param name="kept">The rows for which the predicate is TRUE.</param>
    /// <param name="undecided">
    /// Counts, per column, the rows left out because a value of the row does not fit the column and so cannot be compared. For an unsupported
    /// predicate it names the column whose comparison does not fit, when there is one.
    /// </param>
    public static RowPredicateOutcome TryFilter(
        List<IReadOnlyDictionary<string, object?>> rows,
        PolicyPredicate predicate,
        TableMetadata metadata,
        out List<IReadOnlyDictionary<string, object?>> kept,
        Dictionary<string, int> undecided)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentNullException.ThrowIfNull(metadata);
        kept = [];
        if (Prepare(predicate, metadata) is not { } context)
        {
            return RowPredicateOutcome.Unsupported;
        }

        try
        {
            Validate(context.Predicate.Expression, context);
            foreach (var row in rows)
            {
                if (Passes(row, context, undecided))
                {
                    kept.Add(row);
                }
            }
        }
        catch (UnsupportedPredicateException ex)
        {
            if (ex.Column is { } column)
            {
                undecided[column] = 0;
            }

            kept = [];
            return RowPredicateOutcome.Unsupported;
        }

        return RowPredicateOutcome.Enforceable;
    }

    /// <summary>One row (change events, relation rows): true only when the predicate is TRUE for it; an unenforceable predicate is false.</summary>
    public static bool Matches(IReadOnlyDictionary<string, object?> row, PolicyPredicate predicate, TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentNullException.ThrowIfNull(metadata);
        if (Prepare(predicate, metadata) is not { } context)
        {
            return false;
        }

        try
        {
            Validate(context.Predicate.Expression, context);
            return Passes(row, context, []);
        }
        catch (UnsupportedPredicateException)
        {
            return false;
        }
    }

    /// <summary>Null when a value of the predicate does not fit the type of its column.</summary>
    private static Context? Prepare(PolicyPredicate predicate, TableMetadata metadata)
    {
        var columns = ColumnsOf(metadata);
        var dialect = Autheris.Application.Policy.ColumnTypedRowPolicies.DialectOf(metadata);
        try
        {
            return new Context(PolicyValueTypes.Bind(predicate, name => columns.TryGetValue(name, out var column) ? column.DataType : null, dialect), columns, dialect);
        }
        catch (PolicyValueTypeException)
        {
            return null;
        }
    }

    private static Dictionary<string, TableColumn> ColumnsOf(TableMetadata metadata)
    {
        var columns = new Dictionary<string, TableColumn>(metadata.Columns.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var column in metadata.Columns)
        {
            columns[column.ColumnName] = column;
        }

        return columns;
    }

    private static bool Passes(IReadOnlyDictionary<string, object?> row, Context context, Dictionary<string, int> undecided)
    {
        context.Row = row;
        context.LastColumn = null;
        try
        {
            return Evaluate(context.Predicate.Expression, context) is true;
        }
        catch (MissingColumnException)
        {
            // Fail closed for this row: the predicate cannot be evaluated, so the row must not count as NULL.
        }
        catch (UnsupportedPredicateException)
        {
            // The predicate was checked before the first row, so this is about a value of the row: a text in a number column, NaN, a number beyond decimal.
        }

        if (context.LastColumn is { } column)
        {
            undecided[column] = undecided.GetValueOrDefault(column) + 1;
        }

        return false;
    }

    private sealed class UnsupportedPredicateException(string? column = null) : Exception
    {
        public string? Column { get; } = column;
    }

    private sealed class MissingColumnException : Exception
    {
    }

    private sealed class Context(PolicyPredicate predicate, Dictionary<string, TableColumn> columns, TargetSqlDialect dialect)
    {
        public TargetSqlDialect Dialect { get; } = dialect;

        public PolicyPredicate Predicate { get; } = predicate;

        public Dictionary<string, TableColumn> Columns { get; } = columns;

        public IReadOnlyDictionary<string, object?> Row { get; set; } = new Dictionary<string, object?>();

        /// <summary>The column read last in the current row: the one to name when its value cannot be compared.</summary>
        public string? LastColumn { get; set; }

        public Dictionary<(string Pattern, char? Escape, bool Wildcards), Regex> Patterns { get; } = [];

        public Dictionary<(string Pattern, char? Escape, bool Wildcards), Regex> TolerantPatterns { get; } = [];
    }

    // The whole tree is checked once before any row is evaluated, so short-circuiting can never hide an unsupported node.
    private static void Validate(Expression expression, Context context)
    {
        switch (expression)
        {
            case ColumnReference column:
                if (!context.Columns.ContainsKey(column.Name.SimpleName))
                {
                    throw new UnsupportedPredicateException();
                }

                break;
            case LiteralExpression:
                break;
            case PolicyParameterExpression parameter:
                if (!context.Predicate.Parameters.ContainsKey(parameter.Name))
                {
                    throw new UnsupportedPredicateException();
                }

                break;
            case ParenthesizedExpression paren:
                Validate(paren.Expression, context);
                break;
            case BinaryExpression binary when IsSupported(binary.Operator):
                Validate(binary.Left, context);
                Validate(binary.Right, context);
                if (binary.Operator is not (BinaryOperator.And or BinaryOperator.Or))
                {
                    EnsureComparable(binary.Left, binary.Right, context);
                }

                break;
            case UnaryExpression unary when unary.Operator != UnaryOperator.Negate:
                Validate(unary.Operand, context);
                break;
            case LikeExpression like:
                Validate(like.Operand, context);
                Validate(like.Pattern, context);
                EnsureComparable(like.Operand, like.Pattern, context);
                if (like.Escape is not null)
                {
                    if (like.Escape is not LiteralExpression { Value: string { Length: 1 } })
                    {
                        throw new UnsupportedPredicateException();
                    }
                }

                break;
            case InListExpression list:
                Validate(list.Operand, context);
                foreach (var item in list.Items)
                {
                    Validate(item, context);
                    EnsureComparable(list.Operand, item, context);
                }

                break;
            case BetweenExpression between:
                Validate(between.Operand, context);
                Validate(between.Lower, context);
                Validate(between.Upper, context);
                EnsureComparable(between.Operand, between.Lower, context);
                EnsureComparable(between.Operand, between.Upper, context);
                break;
            case IsDistinctFromExpression distinct:
                Validate(distinct.Left, context);
                Validate(distinct.Right, context);
                EnsureComparable(distinct.Left, distinct.Right, context);
                break;
            default:
                throw new UnsupportedPredicateException();
        }
    }

    /// <summary>A comparison that no value of the column can satisfy or fail is a mistake of the policy, not of a row.</summary>
    private static void EnsureComparable(Expression left, Expression right, Context context)
    {
        if (KindOf(left, context) is { } one && KindOf(right, context) is { } other && one != other)
        {
            throw new UnsupportedPredicateException((left as ColumnReference ?? right as ColumnReference)?.Name.SimpleName);
        }
    }

    /// <summary>What a column or a constant holds; null when it is not known before a row is read (another expression, NULL, a type without a rule).</summary>
    private static Type? KindOf(Expression expression, Context context) => expression switch
    {
        ParenthesizedExpression paren => KindOf(paren.Expression, context),
        ColumnReference column => PolicyValueTypes.RowValueKind(context.Columns[column.Name.SimpleName].DataType),
        LiteralExpression or PolicyParameterExpression => Normalize(Evaluate(expression, context)) switch
        {
            null => null,
            var value when IsNumber(value) => typeof(decimal),
            var value => value.GetType()
        },
        _ => null
    };

    private static bool IsSupported(BinaryOperator op) =>
        op is BinaryOperator.And or BinaryOperator.Or or BinaryOperator.Equal or BinaryOperator.NotEqual
            or BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual;

    // Result: true, false or null (SQL UNKNOWN) for predicates; the normalized value for operands.
    private static object? Evaluate(Expression expression, Context context)
    {
        switch (expression)
        {
            case ColumnReference column:
                return ReadColumn(column, context);
            case LiteralExpression literal:
                return literal.Type == LiteralType.Null ? null : Normalize(literal.Value);
            case PolicyParameterExpression parameter:
                return Normalize(context.Predicate.Parameters[parameter.Name].Value);
            case ParenthesizedExpression paren:
                return Evaluate(paren.Expression, context);
            case BinaryExpression binary:
                return EvaluateBinary(binary, context);
            case UnaryExpression unary:
                return EvaluateUnary(unary, context);
            case LikeExpression like:
                return EvaluateLike(like, context);
            case InListExpression list:
                return EvaluateIn(list, context);
            case BetweenExpression between:
                return EvaluateBetween(between, context);
            case IsDistinctFromExpression distinct:
            {
                var left = Evaluate(distinct.Left, context);
                var right = Evaluate(distinct.Right, context);
                if (left is null || right is null)
                {
                    bool nullDistinct = !(left is null && right is null);
                    return distinct.IsNotDistinctFrom ? !nullDistinct : nullDistinct;
                }

                // Equality of two strings that a collation-tolerant source may decide differently is UNKNOWN (INF-09), so the row is denied
                // whichever way the predicate reads it.
                if (CompareVerdict(BinaryOperator.Equal, left, right) is not { } equal)
                {
                    return null;
                }

                return distinct.IsNotDistinctFrom ? equal : !equal;
            }

            default:
                throw new UnsupportedPredicateException();
        }
    }

    private static object? ReadColumn(ColumnReference column, Context context)
    {
        if (!context.Columns.TryGetValue(column.Name.SimpleName, out var catalogColumn))
        {
            throw new UnsupportedPredicateException();
        }

        context.LastColumn = null;
        if (!context.Row.TryGetValue(catalogColumn.ColumnName, out var value))
        {
            throw new MissingColumnException();
        }

        context.LastColumn = catalogColumn.ColumnName;
        if (!PolicyValueTypes.TryReadRowValue(value, catalogColumn.DataType, context.Dialect, out value))
        {
            throw new MissingColumnException();
        }

        return Normalize(value);
    }

    private static object? EvaluateBinary(BinaryExpression binary, Context context)
    {
        if (binary.Operator is BinaryOperator.And or BinaryOperator.Or)
        {
            var left = AsBoolean(Evaluate(binary.Left, context));
            var right = AsBoolean(Evaluate(binary.Right, context));
            return binary.Operator == BinaryOperator.And
                ? (left is false || right is false ? false : left is null || right is null ? null : true)
                : (left is true || right is true ? true : left is null || right is null ? null : false);
        }

        var l = Evaluate(binary.Left, context);
        var r = Evaluate(binary.Right, context);
        if (l is null || r is null)
        {
            return null;
        }

        return CompareVerdict(binary.Operator, l, r);
    }

    private static bool? Apply(BinaryOperator op, int cmp) => op switch
    {
        BinaryOperator.Equal => cmp == 0,
        BinaryOperator.NotEqual => cmp != 0,
        BinaryOperator.LessThan => cmp < 0,
        BinaryOperator.LessThanOrEqual => cmp <= 0,
        BinaryOperator.GreaterThan => cmp > 0,
        BinaryOperator.GreaterThanOrEqual => cmp >= 0,
        _ => throw new UnsupportedPredicateException()
    };

    /// <summary>
    /// The verdict of a comparison of two non-null operands. INF-09: a source may compare text case- and trailing-space-insensitively, so when
    /// the ordinal verdict and the tolerant verdict disagree the result is UNKNOWN (null) and the row is denied, for negative forms too.
    /// </summary>
    private static bool? CompareVerdict(BinaryOperator op, object left, object right)
    {
        if (left is string a && right is string b)
        {
            bool? ordinal = Apply(op, string.CompareOrdinal(a, b));
            bool? tolerant = Apply(op, string.Compare(a.TrimEnd(), b.TrimEnd(), StringComparison.OrdinalIgnoreCase));
            return ordinal == tolerant ? ordinal : null;
        }

        return Apply(op, Compare(left, right));
    }

    private static object? EvaluateUnary(UnaryExpression unary, Context context)
    {
        var operand = Evaluate(unary.Operand, context);
        return unary.Operator switch
        {
            UnaryOperator.IsNull => operand is null,
            UnaryOperator.IsNotNull => operand is not null,
            UnaryOperator.Not => AsBoolean(operand) is { } b ? !b : null,
            _ => throw new UnsupportedPredicateException()
        };
    }

    private static object? EvaluateIn(InListExpression list, Context context)
    {
        var operand = Evaluate(list.Operand, context);
        if (operand is null)
        {
            return null;
        }

        bool sawNull = false;
        foreach (var item in list.Items)
        {
            var value = Evaluate(item, context);
            if (value is null)
            {
                sawNull = true;
                continue;
            }

            switch (CompareVerdict(BinaryOperator.Equal, operand, value))
            {
                case true:
                    return !list.IsNotIn;
                case null:
                    sawNull = true;
                    break;
            }
        }

        return sawNull ? null : list.IsNotIn;
    }

    private static object? EvaluateBetween(BetweenExpression between, Context context)
    {
        var operand = Evaluate(between.Operand, context);
        var lower = Evaluate(between.Lower, context);
        var upper = Evaluate(between.Upper, context);
        bool? geLower = operand is null || lower is null ? null : CompareVerdict(BinaryOperator.GreaterThanOrEqual, operand, lower);
        bool? leUpper = operand is null || upper is null ? null : CompareVerdict(BinaryOperator.LessThanOrEqual, operand, upper);
        bool? result = geLower is false || leUpper is false ? false : geLower is null || leUpper is null ? null : true;
        return result is { } b && between.IsNotBetween ? !b : result;
    }

    private static object? EvaluateLike(LikeExpression like, Context context)
    {
        var operand = Evaluate(like.Operand, context);
        var pattern = Evaluate(like.Pattern, context);
        if (operand is null || pattern is null)
        {
            return null;
        }

        if (operand is not string text || pattern is not string patternText)
        {
            throw new UnsupportedPredicateException();
        }

        // only an admin-authored pattern (a literal, or a parameter flagged IsLikePattern) keeps its wildcards.
        bool wildcards = like.Pattern switch
        {
            PolicyParameterExpression p => p.IsLikePattern,
            LiteralExpression => true,
            _ => false
        };
        char? escape = like.Escape is LiteralExpression { Value: string { Length: 1 } e } ? e[0] : null;

        var key = (patternText, escape, wildcards);
        if (!context.Patterns.TryGetValue(key, out var regex))
        {
            regex = new Regex(ToRegex(patternText, escape, wildcards), RegexOptions.CultureInvariant | RegexOptions.Singleline, RegexTimeout);
            context.Patterns[key] = regex;
        }

        bool matched = regex.IsMatch(text);
        // INF-09: a case- or trailing-space-insensitive source may match a pattern that the ordinal match rejects; a disagreement is UNKNOWN.
        if (matched != TolerantLikeRegex(context, patternText, escape, wildcards).IsMatch(text))
        {
            return null;
        }

        return like.IsNotLike ? !matched : matched;
    }

    private static Regex TolerantLikeRegex(Context context, string pattern, char? escape, bool wildcards)
    {
        var key = (pattern, escape, wildcards);
        if (!context.TolerantPatterns.TryGetValue(key, out var regex))
        {
            regex = new Regex(ToRegex(pattern, escape, wildcards, trailingSpaces: true), RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.IgnoreCase, RegexTimeout);
            context.TolerantPatterns[key] = regex;
        }

        return regex;
    }

    private static string ToRegex(string pattern, char? escape, bool wildcards, bool trailingSpaces = false)
    {
        var sb = new StringBuilder("\\A");
        for (int i = 0; i < pattern.Length; i++)
        {
            char c = pattern[i];
            if (wildcards && escape is { } esc && c == esc && i + 1 < pattern.Length)
            {
                sb.Append(Regex.Escape(new string(pattern[++i], 1)));
            }
            else if (wildcards && c == '%')
            {
                sb.Append(".*");
            }
            else if (wildcards && c == '_')
            {
                sb.Append('.');
            }
            else
            {
                sb.Append(Regex.Escape(new string(c, 1)));
            }
        }

        return sb.Append(trailingSpaces ? " *\\z" : "\\z").ToString();
    }

    private static bool? AsBoolean(object? value) => value switch
    {
        null => null,
        bool b => b,
        _ => throw new UnsupportedPredicateException()
    };

    private static object? Normalize(object? value) => value switch
    {
        null or DBNull => null,
        DateTimeOffset dto => dto.UtcDateTime,
        DateOnly d => d.ToDateTime(TimeOnly.MinValue),
        sbyte or byte or short or ushort or int or uint or long or ulong or decimal => value,
        double d when double.IsFinite(d) => ToDecimal(d),
        float f when float.IsFinite(f) => ToDecimal(f),
        double or float => throw new UnsupportedPredicateException(),
        _ => value
    };

    private static decimal ToDecimal(double value)
    {
        try
        {
            return DecimalConversions.FromDouble(value);
        }
        catch (OverflowException)
        {
            throw new UnsupportedPredicateException();
        }
    }

    private static bool IsNumber(object value) =>
        value is sbyte or byte or short or ushort or int or uint or long or ulong or decimal;

    // Type-strict: values of different kinds never compare (no '007' = 7, no 7 = '7').
    private static int Compare(object left, object right)
    {
        if (IsNumber(left) && IsNumber(right))
        {
            try
            {
                return DecimalConversions.ToDecimal(left).CompareTo(DecimalConversions.ToDecimal(right));
            }
            catch (OverflowException)
            {
                throw new UnsupportedPredicateException();
            }
        }

        return (left, right) switch
        {
            (string a, string b) => string.CompareOrdinal(a, b),
            (bool a, bool b) => a.CompareTo(b),
            (DateTime a, DateTime b) => a.CompareTo(b),
            (Guid a, Guid b) => a.CompareTo(b),
            _ => throw new UnsupportedPredicateException()
        };
    }
}

/// <summary>Whether the in-memory backend could evaluate a predicate (<see cref="PolicyPredicateRowEvaluator.TryFilter"/>).</summary>
internal enum RowPredicateOutcome
{
    /// <summary>Every node and comparison is implemented; the kept rows are exactly the rows for which the predicate is TRUE.</summary>
    Enforceable,

    /// <summary>The predicate contains something this backend does not implement; no row is kept (fail closed).</summary>
    Unsupported
}
