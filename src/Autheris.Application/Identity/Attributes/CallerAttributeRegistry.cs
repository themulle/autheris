namespace Autheris.Application.Identity.Attributes;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// The active registry as an immutable snapshot (A-7). The generation is compared at most every few seconds (changes of other instances),
/// a local write invalidates at once. A failed reload throws: the resolver treats that as a failed provider call and the filter denies.
/// </summary>
public sealed class CallerAttributeRegistry : ICallerAttributeRegistry, IDisposable
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(5);

    private readonly ICallerAttributeRepository _repository;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private volatile CallerAttributeSnapshot? _snapshot;
    private long _checkedAt;
    private readonly Autheris.Application.State.Caching.ReloadMark _mark = new();

    public CallerAttributeRegistry(ICallerAttributeRepository repository, IOptions<GatewayOptions>? options = null, TimeProvider? time = null)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _ = options;
        _time = time ?? TimeProvider.System;
    }

    public void Invalidate() => _mark.Invalidate();

    public void Dispose() => _reload.Dispose();

    public async ValueTask<CallerAttributeSnapshot> GetAsync(CancellationToken ct)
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
            long generation = await _repository.GetCallerAttributeGenerationAsync(ct).ConfigureAwait(false);
            if (_snapshot == null || _snapshot.Generation != generation)
            {
                var stored = await _repository.LoadCallerAttributeSnapshotAsync(ct).ConfigureAwait(false);
                _snapshot = new CallerAttributeSnapshot(
                    stored.Generation,
                    stored.Attributes.Select(a => a.Definition),
                    stored.ServiceSets.Select(s => s.Set));
            }

            Interlocked.Exchange(ref _checkedAt, _time.GetTimestamp());
            _mark.Loaded(begun);
            return _snapshot;
        }
        catch
        {
            _mark.Invalidate();   // nothing stale is kept after a failed check
            throw;
        }
        finally
        {
            _reload.Release();
        }
    }

    /// <summary>The snapshot, unless it is older than an invalidation or due for a check.</summary>
    private CallerAttributeSnapshot? Current() =>
        _mark.IsCurrent && _snapshot is { } current && _time.GetElapsedTime(Interlocked.Read(ref _checkedAt)) < CheckInterval ? current : null;
}
