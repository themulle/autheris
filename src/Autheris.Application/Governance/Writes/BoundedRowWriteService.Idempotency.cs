namespace Autheris.Application.Governance.Writes;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class BoundedRowWriteService
{
    private sealed record CachedWriteOutcome(string PayloadHash, BoundedRowWriteResult? Result, bool InProgress = false);

    private async Task<(bool ReservedByCaller, BoundedRowWriteResult? ReplayResult)> ReserveOrReplayIdempotencyAsync(
        string scopedIdempotencyKey,
        string payloadHash,
        CancellationToken ct)
    {
        if (_idempotencyStore is null)
        {
            return (false, null);
        }

        var inFlight = new CachedWriteOutcome(payloadHash, Result: null, InProgress: true);
        if (await _idempotencyStore.SetIfNotExistsAsync(scopedIdempotencyKey, inFlight, IdempotencyTtl, ct).ConfigureAwait(false))
        {
            return (true, null);
        }

        var existing = await _idempotencyStore.GetAsync<CachedWriteOutcome>(scopedIdempotencyKey, ct).ConfigureAwait(false);
        if (existing is null)
        {
            throw new BoundedRowWriteException(
                "IDEMPOTENCY_IN_PROGRESS",
                "Unable to acquire idempotency reservation for this write request; retry with the same key.");
        }

        if (!string.Equals(existing.PayloadHash, payloadHash, StringComparison.Ordinal))
        {
            throw new BoundedRowWriteException(
                "IDEMPOTENCY_CONFLICT",
                "The idempotency key was already used with a different request payload.");
        }

        if (existing.InProgress || existing.Result is null)
        {
            throw new BoundedRowWriteException(
                "IDEMPOTENCY_IN_PROGRESS",
                "A write with this idempotency key is currently in progress.");
        }

        return (false, existing.Result with { Replayed = true });
    }

    private async Task FinalizeIdempotencyOutcomeAsync(
        string scopedIdempotencyKey,
        string payloadHash,
        BoundedRowWriteResult result,
        TableIdentifier table,
        BoundedRowWriteOperation operation)
    {
        if (_idempotencyStore is null)
        {
            return;
        }

        try
        {
            await _idempotencyStore.SetAsync(
                scopedIdempotencyKey,
                new CachedWriteOutcome(payloadHash, result, InProgress: false),
                IdempotencyTtl,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(
                ex,
                "Failed to finalize idempotency outcome for {Operation} on {Table}; keeping reservation.",
                operation,
                table);
        }
    }

    private async Task ReleaseIdempotencyReservationBestEffortAsync(
        string scopedIdempotencyKey,
        TableIdentifier table,
        BoundedRowWriteOperation operation)
    {
        if (_idempotencyStore is null)
        {
            return;
        }

        try
        {
            await _idempotencyStore.RemoveAsync(scopedIdempotencyKey, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(
                ex,
                "Failed to release rolled-back or pre-execution idempotency reservation for {Operation} on {Table}.",
                operation,
                table);
        }
    }

    /// <summary>
    /// Tracks how far a write progressed so the idempotency reservation is only released when the outcome is known
    /// to be rolled back (or the statement never ran).
    /// </summary>
    private sealed class WriteOutcomeTracker
    {
        public bool ExecutionStarted { get; private set; }

        public bool Transactional { get; private set; }

        public bool CommitAttempted { get; private set; }

        public bool MayHaveCommitted => ExecutionStarted && (!Transactional || CommitAttempted);

        public void MarkExecutionStarted(bool transactional)
        {
            ExecutionStarted = true;
            Transactional = transactional;
        }

        public void MarkCommitAttempted() => CommitAttempted = true;
    }

    private static string NormalizeIdempotencyKey(string? key)
    {
        var trimmed = key?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Length > MaxIdempotencyKeyLength)
        {
            throw new BoundedRowWriteException("IDEMPOTENCY_KEY_REQUIRED", "A non-empty idempotency key (max 256 characters) is required.");
        }

        return trimmed;
    }
}
