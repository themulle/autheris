namespace Autheris.Application.State.Caching;

using System.Threading;

/// <summary>
/// Whether a snapshot in memory is as new as the last invalidation. A load covers the invalidations that came before it began; one that comes
/// while it runs stays pending, and until the load is finished every reader sees that the snapshot is not current. A flag cannot do both: it is
/// cleared either too early (readers get the previous snapshot during the load) or too late (an invalidation during the load is lost).
/// <para>Readers check <see cref="IsCurrent"/> before they read the snapshot; the loader stores the snapshot before <see cref="Loaded"/>.</para>
/// </summary>
internal sealed class ReloadMark
{
    private long _invalidations = 1;
    private long _loaded;

    public bool IsCurrent => Interlocked.Read(ref _loaded) == Interlocked.Read(ref _invalidations);

    public void Invalidate() => Interlocked.Increment(ref _invalidations);

    /// <summary>The state a load that begins now will cover.</summary>
    public long Begin() => Interlocked.Read(ref _invalidations);

    public void Loaded(long begun) => Interlocked.Exchange(ref _loaded, begun);
}
