namespace Autheris.Application.Sql.Errors;

using System.Globalization;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Visitors;

/// <summary>
/// The way out of a refused <c>convert_timezone</c> call: which call it is and the rule it breaks, with the permitted form. Fixed texts plus the
/// number of the call; never a name, a zone or a value of the statement.
/// </summary>
internal static class TimeZoneHints
{
    public static string? For(SqlTimeZoneException refusal) =>
        refusal.Rule is { } rule && Text(rule) is { } text
            ? string.Create(CultureInfo.InvariantCulture, $"convert_timezone call {refusal.CallNumber} of the statement: {text}")
            : null;

    private static string? Text(SqlTimeZoneRule rule) => rule switch
    {
        SqlTimeZoneRule.CallForm =>
            "write convert_timezone(from_zone, to_zone, value) for a value without time zone or convert_timezone(to_zone, value) for a value with time zone, without a schema, DISTINCT, FILTER, ORDER BY or OVER.",
        SqlTimeZoneRule.TooManyCalls => string.Create(CultureInfo.InvariantCulture,
            $"a statement can have at most {TimeZoneCallValidator.MaxCallsPerStatement} calls. Convert the value once in a derived table or CTE and use its column."),
        SqlTimeZoneRule.NestedTooDeep => string.Create(CultureInfo.InvariantCulture,
            $"calls can be nested at most {TimeZoneCallValidator.MaxNestingDepth} deep. One call converts directly between two zones."),
        SqlTimeZoneRule.ZoneArgument =>
            "a zone must be an IANA name as a string literal or, in a statement on a single data source, a scalar parameter; not a column, an expression or a list.",
        SqlTimeZoneRule.UnknownZonedValue =>
            "the value cannot be traced to a timestamp with time zone. convert_timezone(to_zone, value) accepts a column with time zone, CURRENT_TIMESTAMP, MIN or MAX of these, and a column of a CTE or derived table that comes from them in every branch.",
        SqlTimeZoneRule.ValueWithoutZone =>
            "the value has no time zone. Name the zone it is stored in: convert_timezone(from_zone, to_zone, value).",
        SqlTimeZoneRule.UnknownPlainValue =>
            "the value cannot be traced to a timestamp without time zone. convert_timezone(from_zone, to_zone, value) accepts a column without time zone, a TIMESTAMP literal or CAST(... AS timestamp) without a subquery, also inside date_add.",
        SqlTimeZoneRule.NotAPlainTimestamp =>
            "the value is not a column or literal of type timestamp without time zone. Write convert_timezone(from_zone, to_zone, CAST(value AS timestamp)).",
        SqlTimeZoneRule.ValueWithZone =>
            "the value has a time zone, and a cast that drops it depends on the stored offset or the session. Pass the value with its zone and without a cast: convert_timezone(to_zone, value).",
        SqlTimeZoneRule.MaskedColumn =>
            "the value reads a column that is masked for you. A masked column cannot be converted; leave it out of the call.",
        _ => null
    };
}
