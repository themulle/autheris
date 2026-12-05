namespace Autheris.Application.Common;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Serializes Git-sync applies per authenticated tenant inside one process. Entries are reference counted and
/// removed as soon as the last holder releases, so the registry is bounded by the number of in-flight applies.
/// Re-entrant along one async flow so a composite apply can nest the per-service acquisition.
/// Cross-instance safety relies on the persisted commit compare-and-set, not on this lock.
/// </summary>
public sealed class GitSyncTenantLock
{
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly AsyncLocal<Lease?> _heldByFlow = new();

    /// <summary>Process-wide registry shared by the sync services and the composite endpoint.</summary>
    public static GitSyncTenantLock Shared { get; } = new();

    internal int TrackedTenantCount
    {
        get
        {
            lock (_entries)
            {
                return _entries.Count;
            }
        }
    }

    // Deliberately not an async method: the AsyncLocal marker must be written in the caller's execution context
    // (an async method would discard it on return), so nested acquisitions along the same flow see it.
    public ValueTask<IAsyncDisposable> AcquireAsync(string tenantId, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantId);
        var key = tenantId.Trim();
        // A flow that inherits an active marker (for example tasks started inside a locked flow) is treated as holding
        // the lock; a marker left inactive by a cancelled wait is ignored by the IsActive check below.
        var parent = _heldByFlow.Value;
        for (var held = parent; held is not null; held = held.Parent)
        {
            if (held.IsActive && string.Equals(held.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                return new ValueTask<IAsyncDisposable>(NoopReleaser.Instance);
            }
        }

        Entry entry;
        lock (_entries)
        {
            if (!_entries.TryGetValue(key, out entry!))
            {
                entry = new Entry();
                _entries[key] = entry;
            }

            entry.Users++;
        }

        var lease = new Lease(this, key, entry, parent);
        _heldByFlow.Value = lease;
        var wait = entry.Semaphore.WaitAsync(ct);
        if (wait.IsCompletedSuccessfully)
        {
            lease.IsActive = true;
            return new ValueTask<IAsyncDisposable>(lease);
        }

        return new ValueTask<IAsyncDisposable>(AwaitLeaseAsync(wait, lease));
    }

    private static async Task<IAsyncDisposable> AwaitLeaseAsync(Task wait, Lease lease)
    {
        try
        {
            await wait.ConfigureAwait(false);
        }
        catch
        {
            lease.Abort();
            throw;
        }

        lease.IsActive = true;
        return lease;
    }

    private void Release(string key, Entry entry, bool releaseSemaphore)
    {
        if (releaseSemaphore)
        {
            entry.Semaphore.Release();
        }

        lock (_entries)
        {
            if (--entry.Users == 0)
            {
                _entries.Remove(key);
                entry.Semaphore.Dispose();
            }
        }
    }

    private sealed class Entry
    {
        public SemaphoreSlim Semaphore { get; } = new(1, 1);

        public int Users { get; set; }
    }

    private sealed class NoopReleaser : IAsyncDisposable
    {
        public static readonly NoopReleaser Instance = new();

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class Lease(GitSyncTenantLock owner, string key, Entry entry, Lease? parent) : IAsyncDisposable
    {
        private int _finished;

        public string Key { get; } = key;

        public Lease? Parent { get; } = parent;

        public volatile bool IsActive;

        public void Abort()
        {
            if (Interlocked.Exchange(ref _finished, 1) == 0)
            {
                owner.Release(Key, entry, releaseSemaphore: false);
            }
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _finished, 1) == 0)
            {
                IsActive = false;
                owner._heldByFlow.Value = Parent;
                owner.Release(Key, entry, releaseSemaphore: true);
            }

            return ValueTask.CompletedTask;
        }
    }
}

internal enum GitCommitOrderFailure
{
    None = 0,
    CommitInvalid = 1,
    ExpectedPreviousCommitMismatch = 2,
    StaleCommit = 3
}

internal sealed record PersistedGitCommitInfo(
    string LastCommit,
    long Sequence,
    IReadOnlyList<string> History,
    DateTimeOffset? LastTimestamp);

internal sealed record GitCommitOrderValidationResult(
    GitCommitOrderFailure Failure,
    string? Detail = null);

/// <summary>
/// Stateless Git commit ordering rules. The persisted per-source commit metadata (head, sequence, bounded history,
/// timestamp) is the single source of truth, so ordering cannot drift from the stored state.
/// </summary>
internal static class GitSyncCommitCoordinator
{
    public const string GitCommitSeqMetaKey = "git_commit_seq";
    public const string GitCommitHistoryMetaKey = "git_commit_history";
    public const string GitCommitTimestampMetaKey = "git_commit_timestamp";
    private const int MaxPersistedHistoryEntries = 64;

    public static GitCommitOrderValidationResult ValidateCommitOrder(
        IReadOnlyCollection<string> scopeKeys,
        string commit,
        string? expectedPreviousCommit,
        DateTimeOffset? commitTimestamp,
        IReadOnlyList<string>? parentCommits,
        IReadOnlyDictionary<string, PersistedGitCommitInfo>? persistedByScope)
    {
        ArgumentNullException.ThrowIfNull(scopeKeys);

        var normalizedCommit = commit.Trim().ToLowerInvariant();
        string? trimmedExpected = null;
        if (expectedPreviousCommit is not null)
        {
            trimmedExpected = expectedPreviousCommit.Trim();
            if (trimmedExpected.Length > 0 && !GitSyncScopeValidation.IsValidCommitSha(trimmedExpected))
            {
                return new GitCommitOrderValidationResult(
                    GitCommitOrderFailure.CommitInvalid,
                    "expectedPreviousCommit must be a valid 7..64 character hexadecimal commit SHA.");
            }
        }

        if (parentCommits is not null)
        {
            foreach (var parent in parentCommits)
            {
                var trimmedParent = parent?.Trim();
                if (string.IsNullOrEmpty(trimmedParent) || !GitSyncScopeValidation.IsValidCommitSha(trimmedParent))
                {
                    return new GitCommitOrderValidationResult(
                        GitCommitOrderFailure.CommitInvalid,
                        "Each parentCommit must be a valid 7..64 character hexadecimal commit SHA.");
                }
            }
        }

        var anyExistingHead = false;
        foreach (var scopeKey in scopeKeys)
        {
            PersistedGitCommitInfo? persisted = null;
            persistedByScope?.TryGetValue(scopeKey, out persisted);
            var head = persisted?.LastCommit;
            if (head is not null)
            {
                anyExistingHead = true;
            }

            if (trimmedExpected is not null)
            {
                if (trimmedExpected.Length == 0)
                {
                    if (head is not null)
                    {
                        return new GitCommitOrderValidationResult(
                            GitCommitOrderFailure.ExpectedPreviousCommitMismatch,
                            "A commit has already been applied for the target source; expectedPreviousCommit did not match.");
                    }
                }
                else if (head is not null && !GitSyncScopeValidation.FixedTimeCommitEquals(trimmedExpected, head))
                {
                    return new GitCommitOrderValidationResult(
                        GitCommitOrderFailure.ExpectedPreviousCommitMismatch,
                        "expectedPreviousCommit did not match the last applied commit for the target source.");
                }
            }

            if (persisted is null || head is null || GitSyncScopeValidation.FixedTimeCommitEquals(normalizedCommit, head))
            {
                continue;
            }

            if (persisted.History.Contains(normalizedCommit, StringComparer.OrdinalIgnoreCase))
            {
                return new GitCommitOrderValidationResult(
                    GitCommitOrderFailure.StaleCommit,
                    "The commit was already applied and has been superseded for the target source.");
            }

            if (commitTimestamp.HasValue &&
                persisted.LastTimestamp.HasValue &&
                commitTimestamp.Value < persisted.LastTimestamp.Value)
            {
                return new GitCommitOrderValidationResult(
                    GitCommitOrderFailure.StaleCommit,
                    "The commit timestamp precedes the last applied commit for the target source.");
            }

            if (parentCommits is not null &&
                !parentCommits.Any(p => GitSyncScopeValidation.FixedTimeCommitEquals(p.Trim(), head)))
            {
                return new GitCommitOrderValidationResult(
                    GitCommitOrderFailure.StaleCommit,
                    "The commit is not a descendant of the last applied commit for the target source.");
            }
        }

        if (!string.IsNullOrEmpty(trimmedExpected) && !anyExistingHead)
        {
            return new GitCommitOrderValidationResult(
                GitCommitOrderFailure.ExpectedPreviousCommitMismatch,
                "expectedPreviousCommit was supplied, but no prior commit has been applied for the target source.");
        }

        return new GitCommitOrderValidationResult(GitCommitOrderFailure.None);
    }

    public static (long NextSequence, IReadOnlyList<string> History) PreviewNextMeta(string commit, PersistedGitCommitInfo? persisted)
    {
        var normalizedCommit = commit.Trim().ToLowerInvariant();
        var sameHead = persisted is not null &&
                       GitSyncScopeValidation.FixedTimeCommitEquals(normalizedCommit, persisted.LastCommit);
        var nextSeq = persisted is null ? 1L : sameHead ? Math.Max(1L, persisted.Sequence) : persisted.Sequence + 1L;

        var ordered = persisted is null
            ? new List<string>(1)
            : persisted.History.Where(c => !string.Equals(c, normalizedCommit, StringComparison.OrdinalIgnoreCase)).ToList();
        ordered.Add(normalizedCommit);
        if (ordered.Count > MaxPersistedHistoryEntries)
        {
            ordered.RemoveRange(0, ordered.Count - MaxPersistedHistoryEntries);
        }

        return (nextSeq, ordered);
    }

    public static void ApplyCommitSourceMeta(
        IDictionary<string, string> meta,
        string commit,
        long sequence,
        IReadOnlyList<string> history,
        DateTimeOffset? commitTimestamp,
        string gitCommitMetaKey)
    {
        ArgumentNullException.ThrowIfNull(meta);
        var normalizedCommit = commit.Trim().ToLowerInvariant();
        meta[gitCommitMetaKey] = normalizedCommit;
        meta[GitCommitSeqMetaKey] = sequence.ToString(CultureInfo.InvariantCulture);
        meta[GitCommitHistoryMetaKey] = string.Join(',', history);
        if (commitTimestamp.HasValue)
        {
            meta[GitCommitTimestampMetaKey] = commitTimestamp.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        }
    }

    public static PersistedGitCommitInfo? ReadPersistedCommitInfo(
        IReadOnlyDictionary<string, string>? meta,
        string gitCommitMetaKey)
    {
        if (meta is null ||
            !meta.TryGetValue(gitCommitMetaKey, out var rawCommit) ||
            string.IsNullOrWhiteSpace(rawCommit))
        {
            return null;
        }

        var commit = rawCommit.Trim().ToLowerInvariant();
        if (!GitSyncScopeValidation.IsValidCommitSha(commit))
        {
            return null;
        }

        var seq = 1L;
        if (meta.TryGetValue(GitCommitSeqMetaKey, out var rawSeq) &&
            long.TryParse(rawSeq, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedSeq) &&
            parsedSeq > 0)
        {
            seq = parsedSeq;
        }

        var history = new List<string>();
        if (meta.TryGetValue(GitCommitHistoryMetaKey, out var rawHistory) && !string.IsNullOrWhiteSpace(rawHistory))
        {
            foreach (var token in rawHistory.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var normalized = token.ToLowerInvariant();
                if (GitSyncScopeValidation.IsValidCommitSha(normalized) && !history.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                {
                    history.Add(normalized);
                }
            }
        }

        if (!history.Contains(commit, StringComparer.OrdinalIgnoreCase))
        {
            history.Add(commit);
        }

        DateTimeOffset? timestamp = null;
        if (meta.TryGetValue(GitCommitTimestampMetaKey, out var rawTs) &&
            DateTimeOffset.TryParse(rawTs, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedTs))
        {
            timestamp = parsedTs;
        }

        return new PersistedGitCommitInfo(commit, seq, history, timestamp);
    }

    public static PersistedGitCommitInfo MergePersistedInfos(PersistedGitCommitInfo? current, PersistedGitCommitInfo? incoming)
    {
        if (current is null)
        {
            return incoming!;
        }

        if (incoming is null)
        {
            return current;
        }

        var winner = incoming.Sequence >= current.Sequence ? incoming : current;
        var mergedHistory = new List<string>(current.History.Count + incoming.History.Count);
        foreach (var c in current.History.Concat(incoming.History))
        {
            if (!mergedHistory.Contains(c, StringComparer.OrdinalIgnoreCase))
            {
                mergedHistory.Add(c);
            }
        }

        if (!mergedHistory.Contains(winner.LastCommit, StringComparer.OrdinalIgnoreCase))
        {
            mergedHistory.Add(winner.LastCommit);
        }

        var maxTs = current.LastTimestamp.HasValue && incoming.LastTimestamp.HasValue
            ? (current.LastTimestamp.Value >= incoming.LastTimestamp.Value ? current.LastTimestamp : incoming.LastTimestamp)
            : (current.LastTimestamp ?? incoming.LastTimestamp);

        return new PersistedGitCommitInfo(
            winner.LastCommit,
            Math.Max(current.Sequence, incoming.Sequence),
            mergedHistory,
            maxTs);
    }
}
