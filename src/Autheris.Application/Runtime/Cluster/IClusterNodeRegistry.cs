namespace Autheris.Application.Runtime.Cluster;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>The identity this process registers under. <see cref="NodeId"/> is new for every process start.</summary>
public sealed record ClusterNodeIdentity(string NodeId, string NodeName, bool SharedState);

/// <summary>One heartbeat row. Both instants are database time.</summary>
public sealed record ClusterNodeHeartbeat(string NodeId, string NodeName, DateTimeOffset StartedAt, DateTimeOffset LastSeenAt, bool SharedState);

/// <summary>The result of one heartbeat: the own row as written (its <c>LastSeenAt</c> is the database "now") and the other live rows.</summary>
public sealed record ClusterMembership(ClusterNodeHeartbeat Self, IReadOnlyList<ClusterNodeHeartbeat> LivePeers);

/// <summary>
/// Heartbeat rows of the gateway replicas in the governance database (<c>cluster_nodes</c>). Every timestamp is written and compared with
/// database time, so the clocks of the nodes never matter. Failures throw; the caller decides what an unknown membership means.
/// </summary>
public interface IClusterNodeRegistry
{
    /// <summary>
    /// Writes the heartbeat of <paramref name="self"/> (the start time is kept from the first heartbeat), removes rows not seen for a long
    /// time and returns the rows seen within <paramref name="liveness"/>.
    /// </summary>
    Task<ClusterMembership> HeartbeatAsync(ClusterNodeIdentity self, TimeSpan liveness, CancellationToken ct = default);

    /// <summary>Removes the row of <paramref name="nodeId"/> (graceful stop).</summary>
    Task RemoveAsync(string nodeId, CancellationToken ct = default);
}
