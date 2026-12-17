namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// Group commit of the synchronous (Tier-A) audit appends of this process. Every caller queues its entry and waits for the
/// process-wide append lock; the caller that gets the lock appends all queued entries in one chained batch and one database
/// transaction, then completes every caller of that batch. The chain stays strictly ordered (one writer at a time, the database
/// chain lock is still taken per batch), each caller still returns only after its entry is committed, and a failed batch fails every
/// caller in it (fail-closed). Concurrent appends therefore share one chain-lock acquisition and one commit instead of queuing
/// for one each.
/// </summary>
public partial class GovernanceRepository
{
    /// <summary>Upper bound of the entries one grouped append writes; further queued entries go into the next batch.</summary>
    internal const int AuditGroupCommitMaxBatch = 256;

    private readonly List<PendingAuditAppend> _groupedAppends = [];

    private sealed class PendingAuditAppend(AuditLogEntry entry, string? violation)
    {
        public AuditLogEntry Entry { get; } = entry;

        /// <summary>The latched chain violation at admission of a Tier-A entry (it triggers the one-time fault event).</summary>
        public string? Violation { get; } = violation;

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private async Task AppendGroupedAsync(AuditLogEntry admitted, string? violation, CancellationToken ct)
    {
        var pending = new PendingAuditAppend(admitted, violation);
        lock (_groupedAppends)
        {
            _groupedAppends.Add(pending);
        }

        try
        {
            await EnterAuditLockAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            // Not appended yet: withdraw and fail. Already taken by a batch in flight: its outcome is this caller's outcome.
            if (TryWithdraw(pending))
            {
                throw;
            }

            await pending.Completion.Task.ConfigureAwait(false);
            return;
        }

        try
        {
            // An entry leaves the queue only under the lock and completes before the lock is released, so it is either done or queued.
            if (!pending.Completion.Task.IsCompleted)
            {
                await WriteGroupedBatchAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _auditLock.Release();
        }

        await pending.Completion.Task.ConfigureAwait(false);
    }

    private bool TryWithdraw(PendingAuditAppend pending)
    {
        lock (_groupedAppends)
        {
            return _groupedAppends.Remove(pending);
        }
    }

    /// <summary>
    /// Appends the queued entries (in queue order) as one batch. Runs only while the process-wide append lock is held. The write is not
    /// bound to the leading caller's token: its cancellation must not fail the other callers of the batch (the wait for the lock is
    /// bounded and cancellable, the database commands have their own timeouts).
    /// </summary>
    private async Task WriteGroupedBatchAsync()
    {
        List<PendingAuditAppend> group;
        lock (_groupedAppends)
        {
            int take = Math.Min(_groupedAppends.Count, AuditGroupCommitMaxBatch);
            group = _groupedAppends.GetRange(0, take);
            _groupedAppends.RemoveRange(0, take);
        }

        var entries = new List<AuditLogEntry>(group.Count);
        foreach (var p in group)
        {
            entries.Add(p.Entry);
        }

        try
        {
            await RecordAuditEventsBatchInternalAsync(entries, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            foreach (var p in group)
            {
                p.Completion.TrySetException(ex);
            }

            return;
        }

        foreach (var p in group)
        {
            p.Completion.TrySetResult();
        }

        // The one-time chain fault event follows the first Tier-A entry admitted under a latched violation; it is best effort (logged
        // on failure) and never changes the outcome of the batch, which is already committed.
        if (ViolationPolicy == AuditChainViolationPolicy.AlertOnly)
        {
            return;
        }

        foreach (var p in group)
        {
            if (p.Violation != null)
            {
                await EmitChainFaultEventOnceAsync(p.Entry, p.Violation, CancellationToken.None).ConfigureAwait(false);
                break;
            }
        }
    }
}
