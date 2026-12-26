namespace Autheris.Domain.Model;

using System;

public enum AsyncJobState
{
    Queued = 0,
    Running = 1,
    Completed = 2,
    Failed = 3,
    Cancelled = 4
}

public sealed record AsyncQueryJobRequest(
    string Query,
    string Format = "json",
    int MaxRows = 100_000,
    TimeSpan? Timeout = null)
{
    /// <summary>
    /// The Human-in-the-Loop step-up ticket of the submitting request (<c>X-Autheris-HitL-Ticket</c>), set by the server only: never bound
    /// from the request body and never persisted. The worker hands it to its scope so an approved challenge can be consumed by the job.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? StepUpTicketId { get; init; }
}

/// <summary>The policy a stored result was produced under, for one table.</summary>
/// <param name="PolicyDigest">
/// The keyed digest of the row policies, cell scopes and masks with their bound values; it contains no value. Null (a record written before the
/// digest existed) is compatible with no decision.
/// </param>
public sealed record AsyncJobTablePolicySnapshot(
    bool IsAllowed,
    System.Collections.Generic.IReadOnlyDictionary<string, Interfaces.ColumnAccessLevel> ColumnAccess,
    string? PolicyDigest = null);

public sealed record AsyncJobDescriptor(
    string JobId,
    string SubmittedByUserId,
    string Query,
    string Format,
    AsyncJobState State,
    DateTimeOffset CreatedAt,
    DateTimeOffset? StartedAt = null,
    DateTimeOffset? CompletedAt = null,
    string? ResultFilePath = null,
    long? RowsProduced = null,
    long? BytesProduced = null,
    string? ErrorMessage = null,
    System.Collections.Generic.IReadOnlyList<string>? SubmittedByGroupSids = null,
    System.Collections.Generic.IReadOnlyList<string>? SubmittedByRoles = null,
    System.Collections.Generic.IReadOnlyList<string>? SubmittedByScopes = null,
    long? SubmittedGovernanceEpoch = null,
    System.Collections.Generic.IReadOnlyList<string>? TargetTables = null,
    bool SubmittedGroupResolutionComplete = false,
    System.Collections.Generic.IReadOnlyDictionary<string, AsyncJobTablePolicySnapshot>? SubmittedTableSnapshots = null,
    string? ErrorCode = null,
    string? StepUpTicketId = null,
    bool Truncated = false)
{
    /// <summary>The load time of the oldest stale data product rows in the result file; null for current rows.</summary>
    public DateTimeOffset? StaleAsOf { get; init; }
}

/// <summary>The kind of an asynchronous operation (wire values <c>QUERY_JOB</c>, <c>SQL_STATEMENT</c>, <c>MATERIALIZATION</c>).</summary>
public enum AsyncOperationKind
{
    QueryJob = 0,
    SqlStatement = 1,
    Materialization = 2
}

/// <summary>The links of an asynchronous operation: <c>result</c> only once it completed, <c>cancel</c> only while it is queued or running.</summary>
public sealed record AsyncOperationLinks(string Self, string? Result = null, string? Cancel = null);

/// <summary>A query job as its owner sees it: the shared operation shape (<c>id</c>, <c>kind</c>, <c>state</c>, <c>createdAt</c>, <c>links</c>) plus the job details.</summary>
/// <param name="ErrorCode">The stable code of a failed job (for example <c>STEP_UP_REQUIRED</c>); null when the failure has no governed code.</param>
/// <param name="TicketId">The step-up challenge of a job that failed with <c>STEP_UP_REQUIRED</c>: approve it and resubmit the job with the
/// <c>X-Autheris-HitL-Ticket</c> header.</param>
public sealed record AsyncJobStatusResponse(
    string Id,
    AsyncOperationKind Kind,
    AsyncJobState State,
    DateTimeOffset CreatedAt,
    AsyncOperationLinks Links,
    DateTimeOffset? StartedAt = null,
    DateTimeOffset? CompletedAt = null,
    long? RowsProduced = null,
    long? BytesProduced = null,
    string? ErrorMessage = null,
    string? ErrorCode = null,
    string? TicketId = null,
    bool Truncated = false)
{
    /// <summary>Present when the result contains rows of a data product that could not be refreshed: the load time of the oldest of them.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? StaleAsOf { get; init; }
}
