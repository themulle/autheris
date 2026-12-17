namespace Autheris.Application.Runtime.Cluster;

using System;

/// <summary>What the peer detection concluded about the topology this replica runs in.</summary>
public enum ClusterTopologyStatus
{
    /// <summary>No heartbeat succeeded yet (governance database unreachable or the table missing).</summary>
    Unknown = 0,

    /// <summary>No other live replica.</summary>
    SingleNode = 1,

    /// <summary>Other live replicas and shared cluster state is configured.</summary>
    Clustered = 2,

    /// <summary>One other live replica without shared cluster state, within the rollout grace (a rolling update replaces the pod).</summary>
    RolloutOverlap = 3,

    /// <summary>Several replicas run without shared cluster state: per-replica revocation, lockout, rate limits and leases.</summary>
    Conflict = 4
}

/// <summary>A verdict and the number of live replicas including this one.</summary>
public sealed record ClusterTopologyVerdict(ClusterTopologyStatus Status, int LiveNodes);

/// <summary>
/// Pure evaluation of one membership read. With shared cluster state configured more replicas are expected (<see cref="ClusterTopologyStatus.Clustered"/>).
/// Without it a single extra replica is tolerated while it overlaps this one for at most the rollout grace, because a rolling update
/// (<c>maxSurge: 1</c>) runs the old and the new pod side by side until the old one has terminated. Longer overlap, or two or more other
/// replicas at start, is a <see cref="ClusterTopologyStatus.Conflict"/>.
/// </summary>
public static class ClusterPeerDetector
{
    /// <summary>Interval of the heartbeat.</summary>
    public static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(10);

    /// <summary>A row not refreshed within this window belongs to a replica that is gone (three missed heartbeats).</summary>
    public static readonly TimeSpan Liveness = TimeSpan.FromSeconds(30);

    /// <summary>Time a new replica may need until it is ready, on top of the termination grace of the replica it replaces.</summary>
    public static readonly TimeSpan RolloutStartupAllowance = TimeSpan.FromMinutes(5);

    /// <summary>How long two replicas without shared cluster state may overlap before it is a conflict.</summary>
    public static TimeSpan RolloutGrace(int terminationGracePeriodSeconds) =>
        TimeSpan.FromSeconds(Math.Max(0, terminationGracePeriodSeconds)) + RolloutStartupAllowance + Liveness;

    public static ClusterTopologyVerdict Evaluate(ClusterMembership membership, bool sharedState, bool atStartup, TimeSpan rolloutGrace)
    {
        ArgumentNullException.ThrowIfNull(membership);
        var peers = membership.LivePeers;
        var liveNodes = peers.Count + 1;
        if (peers.Count == 0)
        {
            return new ClusterTopologyVerdict(ClusterTopologyStatus.SingleNode, liveNodes);
        }

        if (sharedState)
        {
            return new ClusterTopologyVerdict(ClusterTopologyStatus.Clustered, liveNodes);
        }

        // A rolling replacement never runs more than one extra replica; a start next to two or more is a multi-node deployment.
        if (atStartup && peers.Count >= 2)
        {
            return new ClusterTopologyVerdict(ClusterTopologyStatus.Conflict, liveNodes);
        }

        var now = membership.Self.LastSeenAt;
        foreach (var peer in peers)
        {
            // The overlap began when the younger of the two started.
            var overlapStart = peer.StartedAt > membership.Self.StartedAt ? peer.StartedAt : membership.Self.StartedAt;
            if (now - overlapStart > rolloutGrace)
            {
                return new ClusterTopologyVerdict(ClusterTopologyStatus.Conflict, liveNodes);
            }
        }

        return new ClusterTopologyVerdict(ClusterTopologyStatus.RolloutOverlap, liveNodes);
    }
}
