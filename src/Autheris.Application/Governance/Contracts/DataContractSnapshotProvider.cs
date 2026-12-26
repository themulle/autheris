namespace Autheris.Application.Governance.Contracts;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State.Caching;

/// <summary>All contracts at one generation of the contract state, indexed by table key and by id.</summary>
public sealed class DataContractSnapshot
{
    public DataContractSnapshot(long generation, DateTimeOffset loadedAt, IReadOnlyList<StoredContract> contracts)
    {
        Generation = generation;
        LoadedAt = loadedAt;
        Contracts = contracts;
        ByTableKey = contracts.ToDictionary(c => c.TableKey, StringComparer.Ordinal);
        ById = contracts.ToDictionary(c => c.Id, StringComparer.Ordinal);
    }

    public long Generation { get; }

    public DateTimeOffset LoadedAt { get; }

    public IReadOnlyList<StoredContract> Contracts { get; }

    public IReadOnlyDictionary<string, StoredContract> ByTableKey { get; }

    public IReadOnlyDictionary<string, StoredContract> ById { get; }
}

/// <summary>
/// What a reader gets from the provider. <see cref="Snapshot"/> is null when no snapshot was ever loaded (then <see cref="Failure"/> says why);
/// <see cref="IsStale"/> is true when the last refresh failed and the snapshot is the last one that was read.
/// </summary>
public sealed record ContractStateView(DataContractSnapshot? Snapshot, bool IsStale, Exception? Failure)
{
    /// <summary>Rethrows the failure that left the view without a snapshot, keeping its original type.</summary>
    public DataContractSnapshot RequireSnapshot()
    {
        if (Snapshot is not null)
        {
            return Snapshot;
        }

        if (Failure is not null)
        {
            ExceptionDispatchInfo.Capture(Failure).Throw();
        }

        throw new InvalidOperationException("The data contract state is unavailable.");
    }
}

/// <summary>
/// The contract snapshot of this replica. It follows the generation of the contract state: the generation is compared at most once per poll interval
/// (and at once after a local write), and the contracts are reloaded only when it changed. A host-only service: modules cannot replace it.
/// </summary>
public interface IDataContractSnapshotProvider
{
    ValueTask<ContractStateView> GetAsync(CancellationToken ct = default);

    /// <summary>Makes the next read compare the generation again (called after a write of this replica).</summary>
    void Invalidate();
}

public sealed class DataContractSnapshotProvider : IDataContractSnapshotProvider
{
    /// <summary>How long a replica trusts its snapshot before it compares the generation again.</summary>
    public static readonly TimeSpan DefaultPollInterval = TimeSpan.FromSeconds(5);

    /// <summary>How long after a failed refresh the next read waits before it tries the store again.</summary>
    public static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(1);

    /// <summary>A refresh that takes longer counts as failed (the snapshot is then served as stale, never waited for without bound).</summary>
    public static readonly TimeSpan RefreshTimeout = TimeSpan.FromSeconds(10);

    private readonly IDataContractStore _store;
    private readonly TimeProvider _time;
    private readonly TimeSpan _poll;
    private readonly object _gate = new();
    private readonly ReloadMark _mark = new();
    private TaskCompletionSource? _inflight;
    private DataContractSnapshot? _snapshot;
    private Exception? _failure;
    private bool _stale;
    private long _nextCheck;

    public DataContractSnapshotProvider(IDataContractStore store, TimeProvider? time = null, TimeSpan? pollInterval = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _time = time ?? TimeProvider.System;
        _poll = pollInterval ?? DefaultPollInterval;
    }

    public void Invalidate() => _mark.Invalidate();

    public async ValueTask<ContractStateView> GetAsync(CancellationToken ct = default)
    {
        if (IsCurrent())
        {
            return new ContractStateView(Volatile.Read(ref _snapshot), Volatile.Read(ref _stale), Volatile.Read(ref _failure));
        }

        // A shared refresh may have begun before the write that this reader follows; the next one did not.
        if (await RefreshIfNeededAsync(ct).ConfigureAwait(false) && !_mark.IsCurrent)
        {
            await RefreshIfNeededAsync(ct).ConfigureAwait(false);
        }

        return new ContractStateView(Volatile.Read(ref _snapshot), Volatile.Read(ref _stale), Volatile.Read(ref _failure));
    }

    /// <summary>Waits for a refresh when one is due. True when it was a refresh that had already been running.</summary>
    private async Task<bool> RefreshIfNeededAsync(CancellationToken ct)
    {
        Task wait;
        var shared = false;
        lock (_gate)
        {
            // One refresh at a time: concurrent readers share it. The caller's token only ends its wait, never the refresh.
            if (IsCurrent())
            {
                return false;
            }

            if (_inflight is { } running)
            {
                wait = running.Task;
                shared = true;
            }
            else
            {
                var mine = _inflight = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                wait = RefreshAsync(mine);
            }
        }

        await wait.WaitAsync(ct).ConfigureAwait(false);
        return shared;
    }

    private bool IsCurrent() => _mark.IsCurrent && _time.GetTimestamp() < Volatile.Read(ref _nextCheck);

    private async Task RefreshAsync(TaskCompletionSource completion)
    {
        // An invalidation that lands during the refresh is not covered by it: the next read refreshes again.
        var begun = _mark.Begin();
#pragma warning disable CA1031 // Fail closed: any failure of the refresh leaves the last snapshot in place, marked stale.
        try
        {
            using var timeout = new CancellationTokenSource(RefreshTimeout);
            var generation = await _store.GetGenerationAsync(timeout.Token).ConfigureAwait(false);
            var current = Volatile.Read(ref _snapshot);
            if (current is null || current.Generation != generation)
            {
                var loaded = await _store.LoadAllAsync(timeout.Token).ConfigureAwait(false);
                Volatile.Write(ref _snapshot, new DataContractSnapshot(loaded.Generation, _time.GetUtcNow(), loaded.Contracts));
            }

            Volatile.Write(ref _stale, false);
            Volatile.Write(ref _failure, null);
            Volatile.Write(ref _nextCheck, _time.GetTimestamp() + ToTicks(_poll));
        }
        catch (Exception ex)
        {
            // The last known snapshot stays; readers see it marked stale. A failed refresh is retried soon, not at the poll interval.
            Volatile.Write(ref _stale, true);
            Volatile.Write(ref _failure, ex);
            Volatile.Write(ref _nextCheck, _time.GetTimestamp() + ToTicks(RetryInterval));
        }
        finally
        {
            _mark.Loaded(begun);
            lock (_gate)
            {
                _inflight = null;
            }

            completion.SetResult();
        }
#pragma warning restore CA1031
    }

    private long ToTicks(TimeSpan span) => (long)(span.TotalSeconds * _time.TimestampFrequency);
}
