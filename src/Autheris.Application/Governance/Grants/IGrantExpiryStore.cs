namespace Autheris.Application.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

public sealed record ExpiringGrantCandidate(
    Consent Consent,
    ConsentWorkflowMode WorkflowMode,
    Guid? ExternalSystemId);

/// <summary>
/// Keyset position of a paged expiry sweep: the sort timestamp and id of the last row of the previous page.
/// </summary>
public readonly record struct GrantExpirySweepCursor(DateTimeOffset At, string Id);

public sealed record GrantExpirySweepSummary(
    int NoticesSent,
    int GrantsExpired,
    int RequestsTimedOut);

/// <summary>
/// Persistence boundary for <see cref="GrantExpiryHostedService"/> sweeps covering expiry notices,
/// expired grant ledger entries, and pending request timeouts.
/// </summary>
public interface IGrantExpiryStore
{
    /// <summary>Default number of rows per sweep page.</summary>
    const int DefaultPageSize = 500;

    /// <summary>
    /// Active grants expiring between <paramref name="now"/> and <paramref name="horizon"/> whose reminder stage is below
    /// <paramref name="maxStage"/>, one keyset page ordered by expiry time and id (soonest-expiring first), starting after
    /// <paramref name="after"/> and holding at most <paramref name="limit"/> rows.
    /// </summary>
    Task<IReadOnlyList<ExpiringGrantCandidate>> GetGrantsWithPendingReminderAsync(
        DateTimeOffset now,
        DateTimeOffset horizon,
        int maxStage,
        GrantExpirySweepCursor? after = null,
        int limit = DefaultPageSize,
        CancellationToken ct = default);

    /// <summary>
    /// Records that reminder <paramref name="stage"/> was sent (compare-and-set: only raises the stored stage) and
    /// appends the <c>grant.expiring</c> event carrying the stage. Returns false when the stage was already recorded.
    /// </summary>
    Task<bool> MarkReminderStageSentAsync(
        ExpiringGrantCandidate candidate,
        int stage,
        DateTimeOffset sentAt,
        CancellationToken ct = default);

    Task<IReadOnlyList<ExpiringGrantCandidate>> GetExpiredGrantsWithoutRecordAsync(
        DateTimeOffset now,
        CancellationToken ct = default);

    /// <summary>
    /// Writes the EXPIRED ledger record, audit entry and <c>grant.expired</c> event once. Returns false, writing nothing, when the
    /// record exists or the consent is no longer active and expired (revoked or renewed since it was listed).
    /// </summary>
    Task<bool> RecordGrantExpiryAsync(
        ExpiringGrantCandidate candidate,
        DateTimeOffset expiredAt,
        CancellationToken ct = default);

    /// <summary>
    /// Undecided requests of all tenants submitted at or before <paramref name="requestedAtOrBefore"/>, one keyset page ordered by
    /// submission time and id (oldest first), starting after <paramref name="after"/> and holding at most <paramref name="limit"/> rows.
    /// </summary>
    Task<IReadOnlyList<ConsentRequest>> GetOpenPendingRequestsAsync(
        DateTimeOffset requestedAtOrBefore,
        GrantExpirySweepCursor? after = null,
        int limit = DefaultPageSize,
        CancellationToken ct = default);

    Task<bool> ExpirePendingRequestAsync(
        ConsentRequest request,
        DateTimeOffset expiredAt,
        CancellationToken ct = default);
}
