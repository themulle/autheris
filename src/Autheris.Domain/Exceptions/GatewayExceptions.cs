using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Domain.Exceptions;

public class GatewaySecurityException : Exception
{
    public string ErrorCode { get; }

    public GatewaySecurityException(string message, string errorCode = "FORBIDDEN")
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public GatewaySecurityException(string message, string errorCode, Exception? innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}

/// <summary>DT-A-2: the principal has no resolvable tenant (S6). Fixed message, never a tenant or claim value (DT-SC-02).</summary>
public sealed class TenantUnresolvedException : GatewaySecurityException
{
    public const string Code = "TENANT_UNRESOLVED";

    public TenantUnresolvedException()
        : base("The caller has no resolvable tenant.", Code)
    {
    }
}

/// <summary>DT-A-2: the tenant claim is invalid, reserved or conflicting (S2/S5). Fixed message, never the claim value (DT-SC-02).</summary>
public sealed class TenantClaimInvalidException : GatewaySecurityException
{
    public const string Code = "TENANT_CLAIM_INVALID";

    public TenantClaimInvalidException()
        : base("The tenant claim of the caller is invalid.", Code)
    {
    }
}

public sealed class GatewayUnauthorizedException : GatewaySecurityException
{
    public GatewayUnauthorizedException(string message = "Authentication is required to query tables.")
        : base(message, "UNAUTHORIZED")
    {
    }

    public GatewayUnauthorizedException(string message, string errorCode)
        : base(message, errorCode)
    {
    }
}

public sealed class GatewayForbiddenException : GatewaySecurityException
{
    public GatewayForbiddenException(string message = "Access denied.")
        : base(message, "FORBIDDEN")
    {
    }

    public GatewayForbiddenException(string message, string errorCode)
        : base(message, errorCode)
    {
    }
}

public class TableNotFoundException : GatewaySecurityException
{
    public TableIdentifier Table { get; }

    public TableNotFoundException(TableIdentifier table)
        : base($"Table '{table}' does not exist.", "NOT_FOUND")
    {
        Table = table;
    }
}

/// <summary>
/// O1/O2: The request names something the caller cannot use (unknown column, denied column, invalid option).
/// Unknown and denied columns produce the same message, so the error is not an existence oracle.
/// Not a <see cref="GatewaySecurityException"/>: it is a client error (400), not an access decision.
/// </summary>
public class GatewayInvalidQueryException : Exception
{
    public string ErrorCode { get; }

    public GatewayInvalidQueryException(string message, string errorCode = "INVALID_QUERY_OPTION")
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public GatewayInvalidQueryException(string message, string errorCode, Exception? innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}

/// <summary>
/// #330: a page size or offset outside its allowed range. The message is a server constant without caller text; it is the only
/// message the GraphQL error shield passes through outside Development.
/// </summary>
public sealed class GatewayPageRangeException : GatewayInvalidQueryException
{
    public const string FixedMessage = "The page size or offset is out of range.";

    public GatewayPageRangeException()
        : base(FixedMessage, "INVALID_QUERY_OPTION")
    {
    }
}

/// <summary>O10: Too many concurrent reads of the same table by the same user (429 with Retry-After).</summary>
public sealed class GatewayThrottledException : Exception
{
    public string ErrorCode => "TOO_MANY_REQUESTS";
    public int RetryAfterSeconds { get; }

    public GatewayThrottledException(int retryAfterSeconds)
        : base("Too many concurrent requests for this table. Retry later.")
    {
        RetryAfterSeconds = Math.Max(1, retryAfterSeconds);
    }

    public GatewayThrottledException(string message, int retryAfterSeconds = 5)
        : base(message)
    {
        RetryAfterSeconds = Math.Max(1, retryAfterSeconds);
    }
}

/// <summary>Too many concurrent queries are active for the resolved client scope or tier (HTTP 429 with Retry-After).</summary>
public sealed class ScopeConcurrencyExceededException : Exception
{
    public string ErrorCode => "SCOPE_CONCURRENCY_EXCEEDED";
    public int RetryAfterSeconds { get; }
    public string? Scope { get; }

    public ScopeConcurrencyExceededException(int maxConcurrentQueries, string? scope = null, int retryAfterSeconds = 1)
        : base("Too many concurrent queries are active for this client scope. Retry later.")
    {
        RetryAfterSeconds = Math.Max(1, retryAfterSeconds);
        Scope = scope;
        MaxConcurrentQueries = maxConcurrentQueries;
    }

    public int MaxConcurrentQueries { get; }
}

/// <summary>
/// O12: The database driver cannot materialize a column type (e.g. SQL Server geography/hierarchyid without
/// Microsoft.SqlServer.Types). The message names the column so the client can exclude it with $select; the driver
/// error stays in the inner exception and is only logged.
/// </summary>
public sealed class GatewayUnsupportedColumnTypeException : Exception
{
    public string ErrorCode => "UNSUPPORTED_COLUMN_TYPE";
    public string ColumnName { get; }
    public string DataTypeName { get; }

    public GatewayUnsupportedColumnTypeException(string columnName, string dataTypeName, Exception? innerException = null)
        : base($"The column '{columnName}' has the database type '{dataTypeName}', which this service cannot return. Exclude it with $select.", innerException)
    {
        ColumnName = columnName;
        DataTypeName = dataTypeName;
    }
}

/// <summary>
/// Issue #447: the data source does not allow the ingress transport of the request. An unknown source and a denied transport
/// produce the same exception, so a caller cannot tell them apart. The echoed logical name is length-capped and stripped of control characters.
/// </summary>
public sealed class TransportNotAllowedException : GatewaySecurityException
{
    public const string Code = "TRANSPORT_NOT_ALLOWED";
    public const int MaxNameLength = 128;

    public TransportNotAllowedException(string? logicalDataSourceName, Options.DataSources.DataSourceTransportFlags transport)
        : base($"Access to data source '{SanitizeName(logicalDataSourceName)}' is not allowed over transport '{transport}'.", Code)
    {
    }

    /// <summary>
    /// True when the gate denied because the source is not usable at all (unknown, or not enabled: removed from <c>DataSources:Allowlist</c>),
    /// not because of the transport. A channel that answers a missing dataset with its own fixed denial answers this one the same way, so a
    /// client cannot tell a dataset of a disabled source from one that does not exist.
    /// </summary>
    public bool SourceNotUsable { get; init; }

    /// <summary>Strips control characters and caps the length of a caller-supplied name before it is echoed, audited or logged (09).</summary>
    public static string SanitizeName(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return string.Empty;
        }

        var buffer = new System.Text.StringBuilder(Math.Min(name.Length, MaxNameLength));
        foreach (char c in name)
        {
            if (buffer.Length >= MaxNameLength)
            {
                break;
            }

            if (!char.IsControl(c))
            {
                buffer.Append(c);
            }
        }

        return buffer.ToString();
    }
}

public sealed class ResourceGroupExhaustedException : GatewaySecurityException
{
    public Model.ResourceGroupTier Tier { get; }
    public string RejectionReason { get; }

    public ResourceGroupExhaustedException(Model.ResourceGroupTier tier, string rejectionReason)
        : base($"Resource group '{tier}' request rejected: {rejectionReason}.", rejectionReason == "QueueFull" ? "RESOURCE_GROUP_QUEUE_FULL" : "RESOURCE_GROUP_TIMEOUT")
    {
        Tier = tier;
        RejectionReason = rejectionReason;
    }
}

/// <summary>
/// S-2: Explicit 501 Not Implemented exception with standardized, non-leaking message (SEC M-10).
/// </summary>
public sealed class GatewayNotImplementedException : Exception
{
    public string ErrorCode => "NOT_IMPLEMENTED";

    public GatewayNotImplementedException(string message = "The requested feature or data source capability is not implemented.", Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

public sealed class ColumnNotReleasedException : GatewaySecurityException
{
    public string ColumnName { get; }

    public ColumnNotReleasedException(string columnName)
        : base($"Column '{columnName}' is not released for this principal.", "COLUMN_NOT_RELEASED")
    {
        ColumnName = columnName;
    }
}

public sealed class FilterOnMaskedColumnException : GatewaySecurityException
{
    public string ColumnName { get; }

    public FilterOnMaskedColumnException(string columnName)
        : base($"Filtering on masked column '{columnName}' is not permitted.", "FILTER_ON_MASKED_COLUMN")
    {
        ColumnName = columnName;
    }
}

/// <summary>
/// The query exceeds the allowed execution cost. The message is for the server log only; clients receive <see cref="FixedMessage"/>.
/// </summary>
public sealed class CostLimitExceededException : GatewaySecurityException
{
    public const string Code = "COST_LIMIT";

    /// <summary>The client text of <see cref="Code"/>: no cost value, limit, table or column name.</summary>
    public const string FixedMessage = "The query exceeds the maximum allowed execution cost.";

    public CostLimitExceededException(string message = FixedMessage)
        : base(message, Code)
    {
    }
}

/// <summary>
/// The query reaches more rows than permitted. The message is for the server log only (it may carry counts and limits);
/// clients receive <see cref="FixedMessage"/>.
/// </summary>
public sealed class RowLimitExceededException : GatewaySecurityException
{
    public const string Code = "ROW_LIMIT";

    /// <summary>The client text of <see cref="Code"/>: no row count, limit, table or relation name.</summary>
    public const string FixedMessage = "The query reaches more rows than permitted. Narrow the filter or request fewer rows.";

    public RowLimitExceededException(string message = FixedMessage)
        : base(message, Code)
    {
    }
}

public sealed class GatewayRateLimitException : GatewaySecurityException
{
    public GatewayRateLimitException(string message = "Rate limit exceeded.")
        : base(message, "RATE_LIMIT")
    {
    }
}


/// <summary>
/// Issue #94 (SD-3): the persisted key/index definition of a table is invalid, so its metadata is unavailable, never "absent".
/// It is a <see cref="TableNotFoundException"/> on purpose: every read transport (REST, WebSQL, OData, GraphQL, MCP, CDC) already
/// maps that exception to its not-found/denied answer, so an unavailable table is indistinguishable from an unknown one (same
/// status, same body, same message) and fails closed everywhere, including in callers added later. Ingestion and write paths catch
/// this type first (it must never be treated as "new table"). The message is the not-found text and names only the table id.
/// </summary>
public sealed class TableMetadataUnavailableException(TableIdentifier table) : TableNotFoundException(table);

/// <summary>
/// Issue #151: a relation write was rejected (invalid key columns, unknown or ambiguous table). The message carries the
/// relation name and column identifiers only.
/// </summary>
public sealed class InvalidRelationException(RelationKeyViolation? violation, string message) : Exception(message)
{
    public RelationKeyViolation? Violation { get; } = violation;
}
