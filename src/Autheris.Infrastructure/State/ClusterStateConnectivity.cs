namespace Autheris.Infrastructure.State;

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Threading;
using StackExchange.Redis;

/// <summary>
/// Tracks the Redis connections of the cluster state providers in this process for the gauge
/// <see cref="RedisClusterStateProvider.ConnectedGaugeName"/>. Connections are held weakly, so a disposed host does not keep its
/// multiplexer alive. Without a tracked connection there is no measurement (single-node in-memory state has no series).
/// </summary>
internal sealed class ClusterStateConnectivity
{
    private readonly Lock _gate = new();
    private readonly List<WeakReference<IConnectionMultiplexer>> _tracked = [];

    /// <summary>The process-wide instance observed by the gauge.</summary>
    public static ClusterStateConnectivity Shared { get; } = new();

    public void Track(IConnectionMultiplexer multiplexer)
    {
        ArgumentNullException.ThrowIfNull(multiplexer);
        lock (_gate)
        {
            _tracked.RemoveAll(reference => !reference.TryGetTarget(out var tracked) || ReferenceEquals(tracked, multiplexer));
            _tracked.Add(new WeakReference<IConnectionMultiplexer>(multiplexer));
        }
    }

    /// <summary><c>null</c> without a live tracked connection; otherwise 1 when every tracked connection is connected, else 0.</summary>
    public int? Current()
    {
        lock (_gate)
        {
            int? value = null;
            foreach (var reference in _tracked)
            {
                if (reference.TryGetTarget(out var multiplexer))
                {
                    value = value == 0 || !multiplexer.IsConnected ? 0 : 1;
                }
            }

            return value;
        }
    }

    /// <summary>The gauge callback: one measurement, or none without a tracked connection.</summary>
    public IEnumerable<Measurement<int>> Observe() =>
        Current() is { } connected ? [new Measurement<int>(connected)] : [];
}
