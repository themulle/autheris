namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Model;

/// <summary>
/// Deferred audit entries of caller-managed transactions: the cluster-wide chain lock is taken right before the commit instead of at the
/// first audit write, so it no longer covers the business work of the transaction.
/// </summary>
public partial class GovernanceRepository
{
    /// <summary>
    /// Audit state of one caller-managed transaction. Entries enlisted with <see cref="EnlistAuditEventAsync"/> wait in
    /// <see cref="Deferred"/> and are chained right before the commit (<see cref="FlushDeferredAuditAsync"/>), so the chain lock is
    /// held only for the append and the commit, not for the business work of the transaction. Once the lock is held
    /// (<see cref="ChainLocked"/>), <see cref="LastSeq"/> and <see cref="LastHash"/> are the chain tail inside the transaction.
    /// </summary>
    internal sealed class AuditTxPendingState
    {
        public long LastSeq { get; set; }
        public string LastHash { get; set; } = AuditSqlCore.AuditGenesisHash;
        public bool ChainLocked { get; set; }
        public List<AuditLogEntry>? Deferred { get; set; }
    }

    /// <summary>
    /// Enlists an audit entry in a caller-managed transaction without taking the chain lock yet: the entry is chained and inserted
    /// right before the commit by <see cref="FlushDeferredAuditAsync"/> (which <c>CommitTransactionAsync</c> runs), so it still commits
    /// atomically with the change while the cluster-wide chain lock covers only the append and the commit. Only for transactions that
    /// commit through <c>CommitTransactionAsync</c>; once the lock is held in the transaction the entry is appended right away.
    /// </summary>
    internal Task EnlistAuditEventAsync(AuditLogEntry entry, DbTransaction tx, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(tx);
        if (_auditRecorder != null)
        {
            return _auditRecorder(entry, tx, ct);
        }

        var state = _pendingAuditTxStates.GetOrAdd(tx, static _ => new AuditTxPendingState());
        if (state.ChainLocked)
        {
            return WriteAuditBatchEnrolledAsync([entry], tx, ct);
        }

        (state.Deferred ??= []).Add(entry);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Appends the deferred audit entries of <paramref name="tx"/>: takes the chain lock, reads the tail and inserts the chained rows in
    /// the transaction. Runs as the last step before the commit; a failure propagates so the caller rolls the change back (fail-closed).
    /// </summary>
    internal async Task FlushDeferredAuditAsync(DbTransaction tx, CancellationToken ct)
    {
        if (!_pendingAuditTxStates.TryGetValue(tx, out var state) || state.Deferred is not { Count: > 0 } deferred)
        {
            return;
        }

        await WriteAuditBatchEnrolledAsync(deferred, tx, ct).ConfigureAwait(false);
        state.Deferred = null;
    }

    /// <summary>
    /// Safety net for a transaction that committed without <see cref="FlushDeferredAuditAsync"/> (a commit that bypassed
    /// <c>CommitTransactionAsync</c>): its entries are not lost but appended through the audit pipeline, and the change is reported
    /// as not acknowledged. If the pipeline refuses them it is marked faulted, so further non-Tier-A writes fail closed.
    /// </summary>
    private AuditUnavailableException AppendUnflushedOutOfBand(List<AuditLogEntry> unflushed)
    {
        AuditSqlCore.LogDeferredAuditCommittedWithoutFlush(unflushed.Count, _logger);
        foreach (var entry in unflushed)
        {
            if (!_auditChannel.Writer.TryWrite(entry))
            {
                _isAuditPipelineFaulted = true;
            }
        }

        return new AuditUnavailableException("The transaction committed without its audit entries; they were appended separately and the change is not acknowledged (fail-closed).");
    }

    /// <summary>The time between two attempts to replay dead letters while the audit pipeline is faulted (test seam).</summary>
    internal TimeSpan DeadLetterRetryInterval { get; set; } = TimeSpan.FromSeconds(30);

    private long _deadLetterRetryAt = Environment.TickCount64;
    private bool _deadLettersReplayed;

    /// <summary>
    /// Waits for channel entries. While the pipeline is faulted no entry is accepted, so the processor itself finds out when the store is back: it
    /// replays the dead letters at an interval, and the first run that ends clears the fault. One run follows the start for what an earlier process left.
    /// </summary>
    private async Task<bool> WaitForAuditEntriesAsync(System.Threading.Channels.ChannelReader<AuditLogEntry> reader)
    {
        var pending = reader.WaitToReadAsync(_auditCts.Token).AsTask();
        while (_isAuditPipelineFaulted || !_deadLettersReplayed)
        {
            var sinceLast = TimeSpan.FromMilliseconds(Environment.TickCount64 - _deadLetterRetryAt);
            if (sinceLast >= DeadLetterRetryInterval)
            {
                await RetryDeadLettersAsync(_auditCts.Token).ConfigureAwait(false);
                _deadLetterRetryAt = Environment.TickCount64;
                continue;
            }

            try
            {
                return await pending.WaitAsync(DeadLetterRetryInterval - sinceLast, _auditCts.Token).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }

        return await pending.ConfigureAwait(false);
    }

    private async Task RetryDeadLettersAsync(CancellationToken ct)
    {
        const int batches = 100;
        try
        {
            while (await ReplayAuditDeadLettersAsync(batches, ct).ConfigureAwait(false) == batches)
            {
            }

            _deadLettersReplayed = true;
            if (_isAuditPipelineFaulted)
            {
                _isAuditPipelineFaulted = false;
                AuditSqlCore.LogPipelineRecovered(_logger);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AuditSqlCore.LogDeadLetterReplayFailed(ex, _logger);
        }
    }

    /// <summary>Appends one replayed batch in the transaction that removes its dead letter, then commits both.</summary>
    private async Task AppendDeadLetterAsync(DbTransaction tx, IReadOnlyList<AuditLogEntry> batch, CancellationToken ct)
    {
        try
        {
            var violation = Volatile.Read(ref _auditChainViolation);
            foreach (var entry in batch)
            {
                await EnlistAuditEventAsync(AuditChainViolationGate.Admit(entry, AuditChainViolationGate.IsTierA(entry), violation, ViolationPolicy, _logger), tx, ct).ConfigureAwait(false);
            }

            await CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await RollbackTransactionAsync(tx, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }
}
