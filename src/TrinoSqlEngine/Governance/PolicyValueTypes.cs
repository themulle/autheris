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
    /// <param name="relateTextAndNumbers">
    /// Convert a number written as text for a numeric column, and a number for a text column. The policy of a decision does, because the database
    /// would convert one side; the evaluator for a predicate without a decision keeps them apart and denies.
    /// </param>
    /// <exception cref="PolicyValueTypeException">A value does not fit its column.</exception>
    public static PolicyPredicate Bind(PolicyPredicate predicate, Func<string, string?> columnType, bool relateTextAndNumbers = false)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentNullException.ThrowIfNull(columnType);
        if (predicate.Parameters.Count == 0)
        {
            return predicate;
        }

        var binder = new PolicyValueBinder(predicate.Parameters, columnType, relateTextAndNumbers);
        var expression = (Expression)binder.Visit(predicate.Expression);
        return binder.Changed ? PolicyPredicate.Create(expression, binder.Values) : predicate;
    }

    /// <summary>One value for a column of <paramref name="columnType"/>; a type without a rule keeps the value.</summary>
    /// <exception cref="FormatException">The value does not fit.</exception>
    /// <exception cref="OverflowException">The value is outside the range of the type.</exception>
    internal static PolicyValue Convert(PolicyValue value, string? columnType, bool relateTextAndNumbers)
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
                return Timestamp(CatalogValueNormalizer.Normalize(Temporal(value.Value), columnType)!, columnType!);
            case CatalogValueNormalizer.Kind.Integer or CatalogValueNormalizer.Kind.Decimal or CatalogValueNormalizer.Kind.Float when relateTextAndNumbers && value.Value is string text:
                return Number(text);
            case CatalogValueNormalizer.Kind.Boolean when relateTextAndNumbers && value.Value is not bool:
                return new PolicyValue(value.Value is string flag ? bool.Parse(flag) : CatalogValueNormalizer.Normalize(value.Value, columnType), SqlParameterType.Boolean);
            case CatalogValueNormalizer.Kind.Text when relateTextAndNumbers && value.Type is SqlParameterType.Int32 or SqlParameterType.Int64 or SqlParameterType.Decimal:
                // The number is compared as text: the column is never converted, which would fail on the first value that is not a number.
                return new PolicyValue(System.Convert.ToString(value.Value, CultureInfo.InvariantCulture), SqlParameterType.String);
            default:
                return value;
        }
    }

    /// <summary>
    /// The value of a row for a column of <paramref name="columnType"/>, so that it compares with a converted policy value: sources that carry
    /// JSON deliver dates and uuids as text. False when the value is not one of the type (the row cannot be judged).
    /// </summary>
    internal static bool TryReadRowValue(object? value, string? columnType, out object? typed)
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

        try
        {
            typed = Convert(new PolicyValue(value, SqlParameterType.String), columnType, relateTextAndNumbers: false).Value;
            return true;
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            return false;
        }
    }

    private static object Temporal(object value) =>
        value is string text && DateTime.TryParseExact(text, ShortFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed) ? parsed : value;

    /// <summary>A text without an offset is UTC for a column with a zone; a column without a zone takes the wall time.</summary>
    private static PolicyValue Timestamp(object value, string columnType)
    {
        bool zoned = CatalogValueNormalizer.IsZoneAware(columnType);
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

    private sealed class PolicyValueBinder(IReadOnlyDictionary<string, PolicyValue> values, Func<string, string?> columnType, bool relateTextAndNumbers) : SqlAstRewriter
    {
        private int _subqueryDepth;

        public Dictionary<string, PolicyValue> Values { get; } = new(values, StringComparer.Ordinal);

        public bool Changed { get; private set; }

        public override SqlNode VisitBinaryExpression(BinaryExpression node)
        {
            if (node.Operator is not (BinaryOperator.Equal or BinaryOperator.NotEqual or BinaryOperator.LessThan or BinaryOperator.LessThanOrEqual
                or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual))
            {
                return base.VisitBinaryExpression(node);
            }

            var (left, right) = (Typed(node.Left, node.Right), Typed(node.Right, node.Left));
            return ReferenceEquals(left, node.Left) && ReferenceEquals(right, node.Right)
                ? base.VisitBinaryExpression(node)
                : node with { Left = left, Right = right };
        }

        public override SqlNode VisitInListExpression(InListExpression node)
        {
            var items = node.Items.Select(item => Typed(item, node.Operand)).ToList();
            return items.SequenceEqual(node.Items, ReferenceEqualityComparer.Instance) ? base.VisitInListExpression(node) : node with { Items = items };
        }

        public override SqlNode VisitBetweenExpression(BetweenExpression node)
        {
            var (lower, upper) = (Typed(node.Lower, node.Operand), Typed(node.Upper, node.Operand));
            return ReferenceEquals(lower, node.Lower) && ReferenceEquals(upper, node.Upper)
                ? base.VisitBetweenExpression(node)
                : node with { Lower = lower, Upper = upper };
        }

        public override SqlNode VisitIsDistinctFromExpression(IsDistinctFromExpression node)
        {
            var (left, right) = (Typed(node.Left, node.Right), Typed(node.Right, node.Left));
            return ReferenceEquals(left, node.Left) && ReferenceEquals(right, node.Right)
                ? base.VisitIsDistinctFromExpression(node)
                : node with { Left = left, Right = right };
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
        private Expression Typed(Expression operand, Expression other)
        {
            if (operand is not PolicyParameterExpression { Origin: ParameterOrigin.Policy } parameter
                || !values.TryGetValue(parameter.Name, out var value)
                || TargetColumn(other) is not { } column)
            {
                return operand;
            }

            PolicyValue typed;
            try
            {
                typed = Convert(value, columnType(column), relateTextAndNumbers);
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
