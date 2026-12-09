namespace Autheris.Application.Governance.Writes;

/// <summary>
/// Stable codes of <see cref="BoundedRowWriteException"/>. GraphQL row mutations carry them as error codes and the REST row routes
/// as problem codes; the client text of each code is fixed by the channel, never taken from the exception.
/// </summary>
public static class BoundedRowWriteErrorCodes
{
    public const string Unauthorized = "UNAUTHORIZED";
    public const string ReadOnlyToken = "READ_ONLY_TOKEN";
    public const string AccessDenied = "ACCESS_DENIED";
    public const string InvalidTenant = "INVALID_TENANT";
    public const string TargetNotFound = "TARGET_NOT_FOUND";
    public const string TargetNotWritable = "TARGET_NOT_WRITABLE";
    public const string WritePolicyInvalid = "WRITE_POLICY_INVALID";
    public const string PrimaryKeyRequired = "PRIMARY_KEY_REQUIRED";
    public const string InvalidColumns = "INVALID_COLUMNS";
    public const string ValidationError = "VALIDATION_ERROR";
    public const string ServerStampedColumnRejected = "SERVER_STAMPED_COLUMN_REJECTED";
    public const string RequiredRowFilterMissing = "REQUIRED_ROW_FILTER_MISSING";
    public const string RowCheckViolation = "ROW_CHECK_VIOLATION";
    public const string RowPolicyExpressionNotAllowed = "ROW_POLICY_EXPRESSION_NOT_ALLOWED";
    public const string DmlWriteConnectionMissing = "DML_WRITE_CONNECTION_MISSING";
    public const string DmlNotSupportedForSource = "DML_NOT_SUPPORTED_FOR_SOURCE";
    public const string IdempotencyKeyRequired = "IDEMPOTENCY_KEY_REQUIRED";
    public const string IdempotencyConflict = "IDEMPOTENCY_CONFLICT";
    public const string IdempotencyInProgress = "IDEMPOTENCY_IN_PROGRESS";
    public const string WriteBudgetExhausted = "WRITE_BUDGET_EXHAUSTED";
    public const string NotImplemented = "NOT_IMPLEMENTED";
    public const string Unavailable = "UNAVAILABLE";
}
