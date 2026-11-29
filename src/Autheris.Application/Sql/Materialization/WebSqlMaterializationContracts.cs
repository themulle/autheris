namespace Autheris.Application.Sql.Materialization;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;

/// <summary>
/// Coarse, non-disclosing reasons returned in <c>410 Gone</c> (<c>MATERIALIZATION_EXPIRED</c>) responses.
/// Never reveals which policy, grant, or table changed, and never reveals whether a foreign handle exists.
/// </summary>
public static class WebSqlMaterializationExpiredReasons
{
    public const string Ttl = "ttl";
    public const string Evicted = "evicted";
    public const string GovernanceChanged = "governance_changed";
    public const string Unavailable = "unavailable";
}

/// <summary>
/// Raised when a materialized handle cannot be used (expired, evicted, invalidated by governance change,
/// unknown, tampered, or bound to a different tenant/identity). Maps to HTTP 410 Gone with code
/// <c>MATERIALIZATION_EXPIRED</c> and a coarse <see cref="Reason"/>.
/// </summary>
public sealed class WebSqlMaterializationExpiredException : Exception
{
    public const string ErrorCode = "MATERIALIZATION_EXPIRED";

    public const string FixedMessage =
        "The materialized result is no longer available. Re-materialize the query and retry once.";

    public string Reason { get; }

    public WebSqlMaterializationExpiredException(string reason)
        : base(FixedMessage)
    {
        Reason = reason switch
        {
            WebSqlMaterializationExpiredReasons.Ttl => WebSqlMaterializationExpiredReasons.Ttl,
            WebSqlMaterializationExpiredReasons.Evicted => WebSqlMaterializationExpiredReasons.Evicted,
            WebSqlMaterializationExpiredReasons.GovernanceChanged => WebSqlMaterializationExpiredReasons.GovernanceChanged,
            _ => WebSqlMaterializationExpiredReasons.Unavailable
        };
    }
}

public sealed record MaterializedColumnInfo(string Name, string DataType);

public sealed record WebSqlMaterializationCreated(
    string Handle,
    DateTimeOffset ExpiresAt,
    int RowCount,
    bool Truncated,
    string NodeId,
    IReadOnlyList<MaterializedColumnInfo> Columns);

public sealed record WebSqlMaterializationStatus(
    DateTimeOffset ExpiresAt,
    int RowCount,
    bool Truncated,
    string NodeId);

public sealed record WebSqlMaterializationQueryResult(
    IReadOnlyList<string> Columns,
    IReadOnlyList<IReadOnlyList<object?>> Rows,
    int TotalRowCount,
    TimeSpan ExecutionDuration,
    string MaterializationId,
    string SourceStatementDigest,
    DateTimeOffset ExpiresAt);

public interface IWebSqlMaterializationService
{
    /// <summary>
    /// Executes a governed WebSQL statement once against the source and stores the governed result in a
    /// node-local, identity- and tenant-bound DuckDB-ready copy with idle + absolute TTL and epoch tracking.
    /// </summary>
    Task<WebSqlMaterializationCreated> MaterializeAsync(
        GovernedSqlQueryRequest request,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default);

    /// <summary>
    /// Validates authentication, caller binding, TTL, and live governance epochs for <paramref name="handle"/>
    /// without returning any row data. Throws <see cref="WebSqlMaterializationExpiredException"/> (410) when unusable.
    /// </summary>
    Task<WebSqlMaterializationStatus> GetStatusAsync(
        string handle,
        ClaimsPrincipal user,
        TenantId tenantId,
        CancellationToken ct = default);

    /// <summary>
    /// Executes a read-only follow-up SQL query against the materialized copy identified by <paramref name="handle"/>
    /// inside a sandboxed in-memory DuckDB session, after validating caller binding, TTL, and live governance epochs.
    /// </summary>
    Task<WebSqlMaterializationQueryResult> ExecuteFollowUpAsync(
        string rewrittenDuckDbSql,
        string handle,
        ClaimsPrincipal user,
        TenantId tenantId,
        int? limit = null,
        CancellationToken ct = default);
}
