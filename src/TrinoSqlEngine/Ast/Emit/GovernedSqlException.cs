namespace TrinoSqlEngine.Ast.Emit;

using System;

/// <summary>Stable error codes of the governed compile and execute path (CR-ADG-34, CR-ADG-35). The codes never change.</summary>
public static class GovernedSqlErrorCodes
{
    public const string ConstraintViolation = "DML_CONSTRAINT_VIOLATION";
    public const string DataError = "SQL_DATA_ERROR";
    public const string ProviderError = "SQL_PROVIDER_ERROR";

    /// <summary>The statement compares or combines values whose types the database does not relate, for example a date with a number (400).</summary>
    public const string TypeMismatch = "SQL_TYPE_MISMATCH";
    public const string CheckOptionViolation = "DML_CHECK_OPTION_VIOLATION";
    public const string CheckedExecutionRequired = "DML_CHECKED_EXECUTION_REQUIRED";

    // WP-X0a (plan section 28.4.3): codes of the compiler and execution error mapping.
    public const string SyntaxError = "SQL_SYNTAX_ERROR";
    public const string ParameterMissing = "SQL_PARAMETER_MISSING";
    public const string ConstructNotSupported = "SQL_CONSTRUCT_NOT_SUPPORTED";
    public const string StatementNotPermitted = "SQL_STATEMENT_NOT_PERMITTED";
    public const string DialectNotSupported = "SQL_DIALECT_NOT_SUPPORTED";
    public const string LimitExceeded = "SQL_LIMIT_EXCEEDED";
    public const string UnfilteredDml = "SQL_UNFILTERED_DML";

    /// <summary>A masked column was used as an aggregate argument or grouping expression.</summary>
    public const string AggregationOnMaskedColumn = "AGGREGATION_ON_MASKED_COLUMN";

    /// <summary>A masked column was used in a filter, join or ordering expression.</summary>
    public const string FilterOnMaskedColumn = "FILTER_ON_MASKED_COLUMN";

    /// <summary>The SQL endpoint is disabled by gateway configuration.</summary>
    public const string EndpointDisabled = "SQL_ENDPOINT_DISABLED";

    /// <summary>The statement uses an identifier with the reserved gateway prefix (a user error, 400; not a gateway defect).</summary>
    public const string ReservedIdentifier = "SQL_RESERVED_IDENTIFIER";

    /// <summary>One code for every "table not usable" cause (not registered, inactive, no columns, denied, hidden column, load failure).</summary>
    public const string PolicyDenied = "SQL_POLICY_DENIED";

    /// <summary>Statement-level rules that do not depend on whether a table exists (DDL, function not permitted, read-only token, missing writer role).</summary>
    public const string PolicyViolation = "SQL_POLICY_VIOLATION";
    public const string AffectedRowsLimit = "DML_AFFECTED_ROWS_LIMIT";
    public const string CompilerInvariant = "SQL_COMPILER_INVARIANT";
    public const string Timeout = "SQL_TIMEOUT";
    public const string SourceUnavailable = "SQL_SOURCE_UNAVAILABLE";
    public const string StatementRejected = "SQL_STATEMENT_REJECTED";

    // client list parameters. Fixed messages, never counts, names or values.
    public const string RequiredFilterColumnMissing = "REQUIRED_FILTER_COLUMN_MISSING";
    public const string ListParamPosition = "SQL_LIST_PARAM_POSITION";
    public const string ListParamType = "SQL_LIST_PARAM_TYPE";
    public const string ListParamNull = "SQL_LIST_PARAM_NULL";
    public const string ListParamTooLarge = "SQL_LIST_PARAM_TOO_LARGE";
    public const string ListParamUnsupported = "SQL_LIST_PARAM_UNSUPPORTED";

    // time zone conversion. Fixed messages, never the zone, the timestamp, a count or the dialect-specific zone id.
    public const string TimeZoneInvalid = "SQL_TIMEZONE_INVALID";
    public const string TimeZoneArgument = "SQL_TIMEZONE_ARGUMENT";
    public const string FunctionUnsupportedDialect = "SQL_FUNCTION_UNSUPPORTED_DIALECT";
    public const string TimeZoneUnavailable = "SQL_TIMEZONE_UNAVAILABLE";

    /// <summary>#296: a string literal contains a sequence the lexer hardening rejects (a documented 400, not a syntax error).</summary>
    public const string LiteralNotPermitted = "SQL_LITERAL_NOT_PERMITTED";

    /// <summary>#310: an aggregate function was applied to a column type it does not accept (400).</summary>
    public const string AggregationInvalidFunctionForType = "AGGREGATION_INVALID_FUNCTION_FOR_TYPE";

    // Issue #132: AST rejection of client three-part/four-part physical database names.
    public const string InvalidIdentifierQualification = "INVALID_IDENTIFIER_QUALIFICATION";

    public const string QueryCostExceeded = "QUERY_COST_QUOTA_EXCEEDED";
    public const string RateLimitExceeded = "RATE_LIMIT_EXCEEDED";
    public const string ServiceUnavailable = "SERVICE_UNAVAILABLE";
    public const string PagingUnsupported = "SQL_PAGING_UNSUPPORTED";
    public const string PagingTokenInvalid = "SQL_PAGING_TOKEN_INVALID";

    /// <summary>A numeric result is outside the range of the gateway's decimal type, or a key value would lose digits when it is read.</summary>
    public const string NumericNotRepresentable = "SQL_NUMERIC_NOT_REPRESENTABLE";
    public const string MethodNotAllowed = "METHOD_NOT_ALLOWED";
    public const string WriteBudgetExhausted = "WRITE_BUDGET_EXHAUSTED";
    public const string DmlWriteConnectionMissing = "DML_WRITE_CONNECTION_MISSING";

    /// <summary>#1801: the data source has no transaction, so governed DML (affected-row cap, check option) cannot be enforced (403).</summary>
    public const string DmlNotSupportedForSource = "DML_NOT_SUPPORTED_FOR_SOURCE";

    public const string RowPolicyExpressionNotAllowed = "ROW_POLICY_EXPRESSION_NOT_ALLOWED";

    /// <summary>The client statement calls a function that is not permitted for the data source (403).</summary>
    public const string FunctionNotPermitted = "SQL_FUNCTION_NOT_PERMITTED";

    /// <summary>The client statement contains a nested block comment, or any comment on a strict surface (400).</summary>
    public const string CommentNotPermitted = "SQL_COMMENT_NOT_PERMITTED";

    /// <summary>The client statement references a column that does not exist on tables that are fully visible to the caller (400).</summary>
    public const string UnknownColumn = "UNKNOWN_COLUMN";

    /// <summary>The fixed, value-free message of a code. It never carries driver text, values or object names.</summary>
    public static string FixedMessage(string code) => code switch
    {
        MethodNotAllowed => "This SQL endpoint cannot be executed via HTTP GET.",
        WriteBudgetExhausted => "Write budget exhausted for this identity. Retry after the budget window resets.",
        DmlWriteConnectionMissing => "DML execution is not enabled for this data source because no dedicated write connection string is configured.",
        DmlNotSupportedForSource => "DML is not supported on this data source: it has no transactional affected-row check.",
        QueryCostExceeded => "The statement cost exceeds the allowed limit. Lower the LIMIT or page with page.size, add a filter or use fewer joins.",
        RateLimitExceeded => "Query cost quota exhausted.",
        ServiceUnavailable => "The service is temporarily unavailable.",
        PagingUnsupported => "Statement paging is not supported for this request.",
        PagingTokenInvalid => "The paging token is invalid or expired.",
        NumericNotRepresentable => "A numeric value of the result is outside the supported range or precision. Cast the value to a text or a smaller numeric type in the statement.",
        ConstraintViolation => "The statement violated a data constraint.",
        DataError => "The statement contained a value that could not be stored or converted.",
        CheckOptionViolation => "The statement wrote a row that the row policy does not permit.",
        CheckedExecutionRequired => "The statement must run through the checked DML executor.",
        ProviderError => "The data source could not execute the statement.",
        TypeMismatch => "The statement compares or combines values of types that do not match. Use a literal or a parameter of the type of the column.",
        SyntaxError => "Invalid SQL syntax.",
        ParameterMissing => "A required statement parameter was not supplied.",
        ConstructNotSupported => "The statement uses a construct that is not supported.",
        StatementNotPermitted => "This kind of statement is not permitted.",
        DialectNotSupported => "The statement is not supported for this data source dialect.",
        LimitExceeded => "The statement exceeds a resource limit.",
        UnfilteredDml => "UPDATE and DELETE statements require a restricting WHERE clause.",
        AggregationOnMaskedColumn => "Masked columns cannot be aggregated or grouped.",
        FilterOnMaskedColumn => "Masked columns cannot be used in filters, joins, or ordering.",
        EndpointDisabled => "The SQL endpoint is disabled by configuration.",
        ReservedIdentifier => "The statement uses an identifier that is reserved by the gateway.",
        PolicyDenied => "Access to a referenced table or column is denied.",
        PolicyViolation => "The SQL statement was rejected by the gateway security policy.",
        AffectedRowsLimit => "The statement would change more rows than permitted.",
        CompilerInvariant => "The statement could not be processed.",
        Timeout => "The SQL statement exceeded the execution time limit. Narrow the query (filter, fewer columns, LIMIT) or contact support with the trace id.",
        SourceUnavailable => "The data source is temporarily unavailable. Retry later.",
        StatementRejected => "The data source rejected the SQL statement.",
        ListParamPosition => "A list parameter is only allowed as the single item of an IN or NOT IN list.",
        ListParamType => "A list parameter has an invalid or mixed element type, or a scalar parameter received a list.",
        ListParamNull => "A list parameter contains an element that is not allowed (null, or text the data source cannot store as given).",
        ListParamTooLarge => "A list parameter exceeds the maximum number of values.",
        ListParamUnsupported => "List parameters are not supported for this statement.",
        TimeZoneInvalid => "The time zone is not supported.",
        TimeZoneArgument => "The time zone conversion arguments are not valid.",
        FunctionUnsupportedDialect => "The function is not supported for this data source dialect.",
        TimeZoneUnavailable => "Time zone conversion is temporarily unavailable.",
        RequiredFilterColumnMissing => "A required filter column was not constrained by the query or an active row policy.",
        InvalidIdentifierQualification => "Database-qualified or server-qualified object names are not permitted.",
        LiteralNotPermitted => "A string literal contains a character sequence that is not permitted; pass the value as a parameter.",
        AggregationInvalidFunctionForType => "The aggregate function is not valid for the type of its argument.",
        RowPolicyExpressionNotAllowed => "The statement uses an expression that is not permitted on a table with a row policy. Use an expression that cannot fail on a row the caller cannot see; the hint names the forms this data source accepts.",
        FunctionNotPermitted => "The statement calls a function that is not permitted for this data source.",
        CommentNotPermitted => "The statement contains a comment that is not permitted.",
        UnknownColumn => "The statement references a column that does not exist.",
        _ => "The statement could not be executed."
    };
}

/// <summary>
/// A provider error of the governed path, reduced to a stable code and a fixed message. No driver text, no value, no object name
/// and no inner exception (the inner exception would carry the driver message); the original error stays in the server-side log.
/// </summary>
public class GovernedSqlException : Exception
{
    public string Code { get; }

    public TargetSqlDialect Dialect { get; }

    public GovernedSqlException(string code, TargetSqlDialect dialect)
        : base(GovernedSqlErrorCodes.FixedMessage(code))
    {
        Code = code;
        Dialect = dialect;
    }
}

/// <summary>
/// CR-ADG-35: an INSERT would have written a row that the table's row policy does not permit (check-option semantics). The
/// statement was rolled back; nothing was written. The message carries no value and no name.
/// </summary>
public sealed class DmlCheckOptionViolationException : GovernedSqlException
{
    public DmlCheckOptionViolationException(TargetSqlDialect dialect)
        : base(GovernedSqlErrorCodes.CheckOptionViolation, dialect)
    {
    }
}

/// <summary>
/// CR-ADG-43: a statement with a row-count check (<see cref="CompiledSql.RequiresRowCountCheck"/>) was bound outside the checked
/// execution path. Running it unchecked would write rows the policy does not permit, so it is refused. Use
/// <see cref="CheckedDmlExecutor"/>.
/// </summary>
public sealed class CheckedExecutionRequiredException : GovernedSqlException
{
    public CheckedExecutionRequiredException(TargetSqlDialect dialect)
        : base(GovernedSqlErrorCodes.CheckedExecutionRequired, dialect)
    {
    }
}

/// <summary>
/// Issue #163: A table-level required filter column was not constrained by the query or an active row policy (fail closed, 400).
/// </summary>
public sealed class RequiredFilterColumnMissingException : GovernedSqlException
{
    public RequiredFilterColumnMissingException(TargetSqlDialect dialect = TargetSqlDialect.PostgreSql)
        : base(GovernedSqlErrorCodes.RequiredFilterColumnMissing, dialect) { }

    public RequiredFilterColumnMissingException(string message)
        : base(GovernedSqlErrorCodes.RequiredFilterColumnMissing, TargetSqlDialect.PostgreSql) { }
}

/// <summary>
/// A numeric value cannot be returned or used as a key without changing it: it is outside the range of <see cref="decimal"/>, or a key
/// value carries more digits than <see cref="decimal"/> keeps. The message is fixed and carries no value.
/// </summary>
public sealed class SqlNumericNotRepresentableException : Exception
{
    public SqlNumericNotRepresentableException()
        : base(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.NumericNotRepresentable))
    {
    }

    public SqlNumericNotRepresentableException(Exception inner)
        : base(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.NumericNotRepresentable), inner)
    {
    }
}

public class SqlCostExceededException : Exception
{
    public int EstimatedCost { get; }
    public int MaxAllowedCost { get; }

    public SqlCostExceededException(int estimatedCost, int maxAllowedCost)
        : base(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.QueryCostExceeded))
    {
        EstimatedCost = estimatedCost;
        MaxAllowedCost = maxAllowedCost;
    }
}

public class SqlQuotaExhaustedException : Exception
{
    public int RetryAfterSeconds { get; }

    public SqlQuotaExhaustedException(int retryAfterSeconds)
        : base(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.RateLimitExceeded))
    {
        RetryAfterSeconds = retryAfterSeconds;
    }
}

public class SqlQuotaUnavailableException : Exception
{
    public SqlQuotaUnavailableException()
        : base(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.ServiceUnavailable))
    {
    }
}

public class SqlPagingUnsupportedException : Exception
{
    public SqlPagingUnsupportedException(string? message = null)
        : base(message ?? GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PagingUnsupported))
    {
    }
}

public class SqlPagingTokenInvalidException : Exception
{
    public SqlPagingTokenInvalidException(string? message = null)
        : base(message ?? GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PagingTokenInvalid))
    {
    }
}
