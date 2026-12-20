namespace Autheris.Application.Olap;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;

/// <summary>#2005: one audit record of a completed staging read; built into an entry only when it is written, in source order.</summary>
internal sealed record FederatedPendingAudit(string EventType, string TargetTable, string Details);

/// <summary>
/// #2005: one completed, budget-checked staging read whose audit records are not written yet. <paramref name="KeySetDrivingName"/>:
/// the staging name under which a later key-set read finds this table (a subtree is never a driving table).
/// </summary>
internal sealed record FederatedSourceRead(
    OlapTableSource Source,
    IReadOnlyList<FederatedPendingAudit> Audits,
    string AuditScope,
    string? KeySetDrivingName);

/// <summary>
/// #2005: the state shared by the reads of one federated staging request. The total row and byte budget is shared by
/// concurrent reads and only changed atomically through <see cref="Charge"/>; the staged tables are only written between
/// batches, never while a read runs.
/// </summary>
internal sealed class FederatedStagingRun(
    ClaimsPrincipal user,
    FederationBudget budget,
    string actorSid,
    Dictionary<string, StagingTableRequest> requestByStagingName)
{
    private int _totalRows;
    private long _totalBytes;

    public ClaimsPrincipal User { get; } = user;

    public FederationBudget Budget { get; } = budget;

    public string ActorSid { get; } = actorSid;

    public Dictionary<string, StagingTableRequest> RequestByStagingName { get; } = requestByStagingName;

    public Dictionary<string, OlapTableSource> StagedByStagingName { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<OlapTableSource> StagedSources { get; } = [];

    public int TotalRows => Volatile.Read(ref _totalRows);

    /// <summary>Adds one read to the shared totals and reports whether the row or the byte budget is now exceeded.</summary>
    public (bool RowsExceeded, int TotalRows, bool BytesExceeded, long TotalBytes) Charge(int rows, long bytes)
    {
        int totalRows = Interlocked.Add(ref _totalRows, rows);
        if (totalRows > Budget.MaxTotalStagedRows)
        {
            return (true, totalRows, false, Volatile.Read(ref _totalBytes));
        }

        long totalBytes = Interlocked.Add(ref _totalBytes, bytes);
        return (false, totalRows, totalBytes > Budget.MaxTotalStagedBytes, totalBytes);
    }
}
