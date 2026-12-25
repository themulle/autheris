namespace TrinoSqlEngine;

using TrinoSqlEngine.Ast.Emit;

/// <summary>The rule of <c>convert_timezone</c> that a call breaks. It says nothing about names, zones or values of the statement.</summary>
public enum SqlTimeZoneRule
{
    /// <summary>The call has the wrong number of arguments, is qualified, or carries DISTINCT, FILTER, OVER or ORDER BY.</summary>
    CallForm,

    /// <summary>The statement has more calls than the engine accepts.</summary>
    TooManyCalls,

    /// <summary>The calls are nested deeper than the engine accepts.</summary>
    NestedTooDeep,

    /// <summary>A zone is neither a string literal nor a scalar parameter.</summary>
    ZoneArgument,

    /// <summary>
    /// The value of the two-argument form cannot be traced to a value with time zone. Also the answer for a column that does not exist for the caller.
    /// </summary>
    UnknownZonedValue,

    /// <summary>The value of the two-argument form is known and has no time zone.</summary>
    ValueWithoutZone,

    /// <summary>
    /// The value of the three-argument form cannot be traced to a timestamp. Also the answer for a column that does not exist for the caller.
    /// </summary>
    UnknownPlainValue,

    /// <summary>The value of the three-argument form is not a timestamp without zone, but can be cast to one.</summary>
    NotAPlainTimestamp,

    /// <summary>The value of the three-argument form has a time zone, or lost it in a cast that depends on the stored offset or the session.</summary>
    ValueWithZone,

    /// <summary>The value reads a column that the caller sees masked.</summary>
    MaskedColumn
}

/// <summary>
/// a time zone conversion was refused. Carries only a stable code (<c>SQL_TIMEZONE_*</c> or
/// <c>SQL_FUNCTION_UNSUPPORTED_DIALECT</c>), the broken rule and the position of the call; the message is the fixed message of the code and never
/// contains the zone, the timestamp or a dialect-specific zone id. It derives from <see cref="Exception"/>, not from <c>SecurityException</c>, so the
/// generic 403 row of the error mapper can never absorb it.
/// </summary>
public sealed class SqlTimeZoneException(string code) : Exception(GovernedSqlErrorCodes.FixedMessage(code))
{
    internal SqlTimeZoneException(SqlTimeZoneRule rule, int callNumber)
        : this(GovernedSqlErrorCodes.TimeZoneArgument)
    {
        Rule = rule;
        CallNumber = callNumber;
    }

    public string Code { get; } = code;

    /// <summary>The broken rule of a <c>SQL_TIMEZONE_ARGUMENT</c>; null when the refusal did not come from the validation of a call.</summary>
    public SqlTimeZoneRule? Rule { get; }

    /// <summary>The refused call, counted from 1 in the order of the statement text; null when it is not known.</summary>
    public int? CallNumber { get; }

    /// <summary>1-based line of the refused call, when it was found in the statement text.</summary>
    public int? Line { get; private set; }

    /// <summary>1-based column of the refused call, when it was found in the statement text.</summary>
    public int? Column { get; private set; }

    internal void LocateAt(int line, int column)
    {
        Line = line;
        Column = column;
    }
}
