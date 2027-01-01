namespace TrinoSqlEngine.Governance;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>A value of a row policy does not fit the catalog type of the column it is compared with. The message names the column, never the value.</summary>
public sealed class PolicyValueTypeException(string column)
    : SecurityException($"A row policy value does not fit the type of column '{column}'.")
{
    public string Column { get; } = column;
}

/// <summary>
/// The one rule that gives a row policy value the type of the catalog column it is compared with. Values of grants and policies come from
/// JSON, so a date, a timestamp or a uuid is always written as text; a database with strict types refuses to compare that text with the
/// column, and values of different kinds never compare in memory. Every channel uses the converted value: bound as a typed parameter by the
/// SQL paths, compared as a typed value by the in-memory evaluator. A value that does not fit is an error, never a comparison as text.
/// </summary>
public static class PolicyValueTypes
{
    /// <summary>Forms of a date or timestamp that are accepted in addition to those of <see cref="ClientBindFamilyCheck"/>.</summary>
    private static readonly string[] ShortFormats = ["yyyyMMdd", "yyyy-MM-ddTHH:mm", "yyyy-MM-dd HH:mm"];

    /// <summary>
    /// The predicate with every value converted to the type of its column. <paramref name="columnType"/> returns the catalog type of a column of
    /// the protected table (null when it is unknown; its values stay as they are). Applying it again changes nothing.
    /// </summary>
    /// <param name="predicate">The predicate over the protected table.</param>
    /// <param name="columnType">The catalog type of a column of the protected table.</param>
    /// <param name="dialect">The database of the table: the same type name has a zone in one database and none in another.</param>
    /// <param name="relateTextAndNumbers">
    /// Convert a number written as text for a numeric column, and a number for a text column. The policy of a decision does, because the database
    /// would convert one side; the evaluator for a predicate without a decision keeps them apart and denies. A number fits a text column only
    /// where it selects rows that equal it: <c>10000</c> is between <c>1000</c> and <c>1999</c> as text, and a row that is excluded with
    /// <c>5</c> can be stored as <c>005</c>. Any other comparison, and any comparison under <c>NOT</c> (a deny grant), does not fit.
    /// </param>
    /// <exception cref="PolicyValueTypeException">A value does not fit its column.</exception>
    public static PolicyPredicate Bind(PolicyPredicate predicate, Func<string, string?> columnType, TargetSqlDialect dialect, bool relateTextAndNumbers = false)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentNullException.ThrowIfNull(columnType);
        if (predicate.Parameters.Count == 0)
        {
            return predicate;
        }

        var binder = new PolicyValueBinder(predicate.Parameters, columnType, dialect, relateTextAndNumbers);
        var expression = (Expression)binder.Visit(predicate.Expression);
        return binder.Changed ? PolicyPredicate.Create(expression, binder.Values) : predicate;
    }

    /// <summary>The column holds text, so a number is compared with it as text.</summary>
    public static bool IsTextColumn(string? columnType) => CatalogValueNormalizer.IsText(columnType);

    /// <summary>A LIKE pattern compares with text only; an unknown type is not judged.</summary>
    public static bool IsPatternColumn(string? columnType) =>
        CatalogValueNormalizer.KindOf(columnType) is CatalogValueNormalizer.Kind.Text or CatalogValueNormalizer.Kind.Unsupported;

    /// <summary>True when the text of a number compares with the column like the number does only for equality: the column holds text.</summary>
    private static bool IsNumberForText(PolicyValue value, string? columnType) =>
        value.Type is SqlParameterType.Int32 or SqlParameterType.Int64 or SqlParameterType.Decimal or SqlParameterType.Double && CatalogValueNormalizer.IsText(columnType);

    /// <summary>One value for a column of <paramref name="columnType"/>; a type without a rule keeps the value.</summary>
    /// <exception cref="FormatException">The value does not fit.</exception>
    /// <exception cref="OverflowException">The value is outside the range of the type.</exception>
    internal static PolicyValue Convert(PolicyValue value, string? columnType, TargetSqlDialect dialect, bool relateTextAndNumbers)
    {
        if (value.Value is null or DBNull)
        {
            return value;
        }

        switch (CatalogValueNormalizer.KindOf(columnType))
        {
            case CatalogValueNormalizer.Kind.Uuid:
                return new PolicyValue((Guid)CatalogValueNormalizer.Normalize(value.Value, columnType)!, SqlParameterType.Uuid);
            case CatalogValueNormalizer.Kind.Date:
                return new PolicyValue((DateOnly)CatalogValueNormalizer.Normalize(Temporal(value.Value), columnType)!, SqlParameterType.Date);
            case CatalogValueNormalizer.Kind.DateTime:
                bool zoned = IsZoned(dialect, columnType!);
                var stamp = Timestamp(CatalogValueNormalizer.Normalize(Temporal(value.Value), zoned ? ZonedType : columnType)!, zoned);
                return dialect == TargetSqlDialect.SqlServer && string.Equals(columnType!.Trim(), "datetime", StringComparison.OrdinalIgnoreCase)
                    ? stamp with { Value = InDatetimeSteps((DateTime)stamp.Value!) }
                    : stamp;
            case CatalogValueNormalizer.Kind.Integer or CatalogValueNormalizer.Kind.Decimal or CatalogValueNormalizer.Kind.Float when relateTextAndNumbers && value.Value is string text:
                return Number(text);
            case CatalogValueNormalizer.Kind.Boolean when relateTextAndNumbers && value.Value is not bool:
                return new PolicyValue(value.Value is string flag ? bool.Parse(flag) : CatalogValueNormalizer.Normalize(value.Value, columnType), SqlParameterType.Boolean);
            case CatalogValueNormalizer.Kind.Text when relateTextAndNumbers && IsNumberForText(value, columnType):
                // The number is compared as text: the column is never converted, which would fail on the first value that is not a number.
                return new PolicyValue(System.Convert.ToString(value.Value, CultureInfo.InvariantCulture), SqlParameterType.String);
            default:
                return value;
        }
    }

    /// <summary>
    /// The value of a row for a column of <paramref name="columnType"/>, so that it compares with a converted policy value: sources that carry
    /// JSON deliver dates, uuids and some numbers as text. False when the value is not one of the type (the row cannot be judged).
    /// </summary>
    internal static bool TryReadRowValue(object? value, string? columnType, TargetSqlDialect dialect, out object? typed)
    {
        typed = value;
        if (value is not (string or DateTimeOffset or DateOnly))
        {
            return true;
        }

        if (CatalogValueNormalizer.KindOf(columnType) is CatalogValueNormalizer.Kind.Text or CatalogValueNormalizer.Kind.Unsupported)
        {
            return true;
        }

        if (RowValueKind(columnType) == typeof(decimal))
        {
            typed = value is string text && decimal.TryParse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var number) ? number : value;
            return true;
        }

        try
        {
            typed = Convert(new PolicyValue(value, SqlParameterType.String), columnType, dialect, relateTextAndNumbers: false).Value;
            return true;
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            return false;
        }
    }

    /// <summary>
    /// The .NET type every usable row value of the column is compared as (<see cref="decimal"/> for a number); null where a source can return values of
    /// more than one: a boolean as a number, and anything in a text column, which is also how columns without a known type are declared.
    /// </summary>
    internal static Type? RowValueKind(string? columnType) => CatalogValueNormalizer.KindOf(columnType) switch
    {
        CatalogValueNormalizer.Kind.Integer or CatalogValueNormalizer.Kind.Decimal or CatalogValueNormalizer.Kind.Float => typeof(decimal),
        CatalogValueNormalizer.Kind.Uuid => typeof(Guid),
        CatalogValueNormalizer.Kind.Date or CatalogValueNormalizer.Kind.DateTime => typeof(DateTime),
        _ => null
    };

    private static object Temporal(object value) =>
        value is string text && DateTime.TryParseExact(text, ShortFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed) ? parsed : value;

    /// <summary>SQL Server stores <c>datetime</c> in steps of 1/300 second and compares it exactly: <c>.333</c> means the stored <c>.3333333</c>.</summary>
    private static DateTime InDatetimeSteps(DateTime value)
    {
        long fraction = value.Ticks % TimeSpan.TicksPerSecond;
        var steps = Math.Round(fraction * 300m / TimeSpan.TicksPerSecond, MidpointRounding.AwayFromZero);
        return value.AddTicks((long)Math.Round(steps * TimeSpan.TicksPerSecond / 300m, MidpointRounding.AwayFromZero) - fraction);
    }

    private const string ZonedType = "timestamptz";

    /// <summary>The column holds an instant: by its name in most databases, and TIMESTAMP itself on Databricks (its type without a zone is TIMESTAMP_NTZ).</summary>
    private static bool IsZoned(TargetSqlDialect dialect, string columnType) =>
        CatalogValueNormalizer.IsZoneAware(columnType) || ColumnBindAdapter.TemporalKind(dialect, columnType) == ColumnTemporalKind.WithZone;

    /// <summary>A text without an offset is UTC for a column with a zone; a column without a zone takes the wall time.</summary>
    private static PolicyValue Timestamp(object value, bool zoned)
    {
        return value switch
        {
            DateTimeOffset offset when zoned => new PolicyValue(offset.ToUniversalTime(), SqlParameterType.TimestampTz),
            DateTime plain when zoned => new PolicyValue(new DateTimeOffset(DateTime.SpecifyKind(plain, DateTimeKind.Utc)), SqlParameterType.TimestampTz),
            DateTimeOffset offset => new PolicyValue(DateTime.SpecifyKind(offset.UtcDateTime, DateTimeKind.Unspecified), SqlParameterType.Timestamp),
            DateTime plain => new PolicyValue(DateTime.SpecifyKind(plain, DateTimeKind.Unspecified), SqlParameterType.Timestamp),
            _ => throw new FormatException(),
        };
    }

    private static PolicyValue Number(string text)
    {
        var number = decimal.Parse(text, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture);
        return number == decimal.Truncate(number) && number is >= long.MinValue and <= long.MaxValue
            ? new PolicyValue((long)number, SqlParameterType.Int64)
            : new PolicyValue(number, SqlParameterType.Decimal);
    }

    private sealed class PolicyValueBinder(
        IReadOnlyDictionary<string, PolicyValue> values, Func<string, string?> columnType, TargetSqlDialect dialect, bool relateTextAndNumbers) : SqlAstRewriter
    {
        private int _subqueryDepth;
        private bool _negated;

        public Dictionary<string, PolicyValue> Values { get; } = new(values, StringComparer.Ordinal);

        public bool Changed { get; private set; }

        public override SqlNode VisitBinaryExpression(BinaryExpression node)
        {
            if (node.Operator is not (BinaryOperator.Equal or BinaryOperator.NotEqual or BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual
                or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual))
            {
                return base.VisitBinaryExpression(node);
            }

            bool equality = node.Operator == BinaryOperator.Equal;
            var (left, right) = (Typed(node.Left, node.Right, equality), Typed(node.Right, node.Left, equality));
            return ReferenceEquals(left, node.Left) && ReferenceEquals(right, node.Right)
                ? base.VisitBinaryExpression(node)
                : node with { Left = left, Right = right };
        }

        public override SqlNode VisitInListExpression(InListExpression node)
        {
            var items = node.Items.Select(item => Typed(item, node.Operand, equality: !node.IsNotIn)).ToList();
            return items.SequenceEqual(node.Items, ReferenceEqualityComparer.Instance) ? base.VisitInListExpression(node) : node with { Items = items };
        }

        public override SqlNode VisitBetweenExpression(BetweenExpression node)
        {
            var (lower, upper) = (Typed(node.Lower, node.Operand, equality: false), Typed(node.Upper, node.Operand, equality: false));
            return ReferenceEquals(lower, node.Lower) && ReferenceEquals(upper, node.Upper)
                ? base.VisitBetweenExpression(node)
                : node with { Lower = lower, Upper = upper };
        }

        public override SqlNode VisitIsDistinctFromExpression(IsDistinctFromExpression node)
        {
            var (left, right) = (Typed(node.Left, node.Right, node.IsNotDistinctFrom), Typed(node.Right, node.Left, node.IsNotDistinctFrom));
            return ReferenceEquals(left, node.Left) && ReferenceEquals(right, node.Right)
                ? base.VisitIsDistinctFromExpression(node)
                : node with { Left = left, Right = right };
        }

        /// <summary>Everything under NOT excludes rows; a second NOT does not restore the plain comparison, so it stays refused.</summary>
        public override SqlNode VisitUnaryExpression(UnaryExpression node)
        {
            if (node.Operator != UnaryOperator.Not)
            {
                return base.VisitUnaryExpression(node);
            }

            bool outer = _negated;
            _negated = true;
            try
            {
                return base.VisitUnaryExpression(node);
            }
            finally
            {
                _negated = outer;
            }
        }

        public override SqlNode VisitSelectStatement(SelectStatement node)
        {
            _subqueryDepth++;
            try
            {
                return base.VisitSelectStatement(node);
            }
            finally
            {
                _subqueryDepth--;
            }
        }

        /// <summary><paramref name="operand"/> with the type of the column on the other side; the same instance when nothing changes.</summary>
        private Expression Typed(Expression operand, Expression other, bool equality)
        {
            if (operand is not PolicyParameterExpression { Origin: ParameterOrigin.Policy } parameter
                || !values.TryGetValue(parameter.Name, out var value)
                || TargetColumn(other) is not { } column)
            {
                return operand;
            }

            var type = columnType(column);
            if (relateTextAndNumbers && (!equality || _negated) && IsNumberForText(value, type))
            {
                throw new PolicyValueTypeException(column);
            }

            PolicyValue typed;
            try
            {
                typed = Convert(value, type, dialect, relateTextAndNumbers);
            }
            catch (Exception ex) when (ex is FormatException or OverflowException)
            {
                throw new PolicyValueTypeException(column);
            }

            if (typed.Type == value.Type && Equals(typed.Value, value.Value))
            {
                return operand;
            }

            Changed = true;
            // The converted value has a name of its own: one value can be compared with columns of different types (a caller attribute), and the
            // name depends on nothing but the value and its type, so predicates that are converted separately still combine.
            var name = $"{parameter.Name}_{typed.Type}".ToLowerInvariant();
            Values[name] = typed;
            return parameter with { Name = name, Type = typed.Type };
        }

        /// <summary>The column of the protected table: written alone, or with the target alias; inside a subquery only the alias names it.</summary>
        private string? TargetColumn(Expression expression)
        {
            if (expression is not ColumnReference { Name.Parts: { Count: 1 or 2 } parts })
            {
                return null;
            }

            bool aliased = parts.Count == 2 && string.Equals(parts[0].Value, RowFilterAliases.Target, StringComparison.OrdinalIgnoreCase);
            return aliased || (parts.Count == 1 && _subqueryDepth == 0) ? parts[^1].Value : null;
        }
    }
}
