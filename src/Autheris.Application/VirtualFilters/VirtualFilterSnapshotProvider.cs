namespace Autheris.Application.VirtualFilters;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.State.Caching;
using Microsoft.Extensions.Options;

/// <summary>
/// Keeps the current virtual filter snapshot. The generation is compared at most every
/// <see cref="VirtualFilterOptions.GenerationCheckSeconds"/> (changes from other instances arrive within that time);
/// a local write invalidates immediately. A failed check keeps nothing stale: it throws, and the resolver denies.
/// </summary>
public sealed class VirtualFilterSnapshotProvider : IVirtualFilterSnapshotProvider, IEnforceableVirtualFilterSnapshots, IDisposable
{
    private readonly IVirtualFilterRepository _repository;
    private readonly TimeSpan _checkInterval;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private volatile VirtualFilterSnapshot? _snapshot;
    private long _checkedAtTicks;
    private readonly ReloadMark _mark = new();
    private readonly IContainerOwnership _ownership;
    private volatile EnforceableSnapshot? _enforceable;

    /// <summary>Container ownership is not part of the snapshot generation, so the verdict on SQL filters is renewed at this interval.</summary>
    internal TimeSpan OwnershipCheckInterval { get; set; } = TimeSpan.FromSeconds(30);

    private sealed record EnforceableSnapshot(VirtualFilterSnapshot Source, VirtualFilterSnapshot Enforceable, long CheckedAt);

    public VirtualFilterSnapshotProvider(IVirtualFilterRepository repository, IContainerOwnership ownership, IOptions<GatewayOptions>? options = null, TimeProvider? time = null)
    {
        _ownership = ownership ?? throw new ArgumentNullException(nameof(ownership));
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _checkInterval = TimeSpan.FromSeconds(Math.Max(0, options?.Value?.VirtualFilters?.GenerationCheckSeconds ?? 5));
        _time = time ?? TimeProvider.System;
    }

    public void Invalidate() => _mark.Invalidate();

    public async ValueTask<VirtualFilterSnapshot> GetEnforceableAsync(CancellationToken ct = default)
    {
        var snapshot = await GetAsync(ct).ConfigureAwait(false);
        var cached = _enforceable;
        var now = _time.GetTimestamp();
        if (cached is not null && ReferenceEquals(cached.Source, snapshot) && _time.GetElapsedTime(cached.CheckedAt, now) < OwnershipCheckInterval)
        {
            return cached.Enforceable;
        }

        var enforceable = await StaleSqlFilterGuard.ApplyAsync(snapshot, _ownership, ct).ConfigureAwait(false);
        _enforceable = new EnforceableSnapshot(snapshot, enforceable, now);
        return enforceable;
    }

    public void Dispose() => _reload.Dispose();

    public async ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default)
    {
        if (Current() is { } current)
        {
            return current;
        }

        await _reload.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Current() is { } loaded)
            {
                return loaded; // by the request that held the lock
            }

            var begun = _mark.Begin();
            long generation = await _repository.GetGenerationAsync(ct).ConfigureAwait(false);
            if (_snapshot == null || _snapshot.Generation != generation)
            {
                _snapshot = await _repository.LoadSnapshotAsync(ct).ConfigureAwait(false);
            }

            Interlocked.Exchange(ref _checkedAtTicks, _time.GetTimestamp());
            _mark.Loaded(begun);
            return _snapshot;
        }
        catch
        {
            // A failed check leaves the invalidation pending: the next request checks again instead of serving the previous snapshot.
            _mark.Invalidate();
            throw;
        }
        finally
        {
            _reload.Release();
        }
    }

    /// <summary>The snapshot, unless it is older than an invalidation or due for a check.</summary>
    private VirtualFilterSnapshot? Current() =>
        _mark.IsCurrent && _snapshot is { } current && _time.GetElapsedTime(Interlocked.Read(ref _checkedAtTicks)) < _checkInterval ? current : null;
}
