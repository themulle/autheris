namespace Autheris.Application.Runtime.Cluster;

using System.Collections.Generic;
using System.Threading;

/// <summary>
/// The current peer detection verdict of this replica, written by <see cref="ClusterPeerDetectionService"/> and read per request by the
/// topology gate and by the health report. Before the first heartbeat the status is <see cref="ClusterTopologyStatus.Unknown"/>.
/// </summary>
public sealed class ClusterPeerState
{
    private sealed record MembershipSnapshot(string? LocalNodeId, IReadOnlyList<string> LiveNodeIds);

    private ClusterTopologyVerdict _verdict = new(ClusterTopologyStatus.Unknown, 0);
    private MembershipSnapshot _membership = new(null, []);
    private int _detectionAvailable;
    private int _enforced;

    public ClusterTopologyStatus Status => Volatile.Read(ref _verdict).Status;

    /// <summary>Live replicas including this one (0 before the first heartbeat).</summary>
    public int LiveNodes => Volatile.Read(ref _verdict).LiveNodes;

    /// <summary>The node ID of this replica, if recorded by peer detection.</summary>
    public string? LocalNodeId => Volatile.Read(ref _membership).LocalNodeId;

    /// <summary>Distinct sorted live node IDs observed at the last heartbeat.</summary>
    public IReadOnlyList<string> LiveNodeIds => Volatile.Read(ref _membership).LiveNodeIds;

    /// <summary>False when the last heartbeat failed; the status is then the last known verdict.</summary>
    public bool DetectionAvailable => Volatile.Read(ref _detectionAvailable) == 1;

    /// <summary>True outside Development: a conflict rejects requests. In Development it is logged and reported only.</summary>
    public bool Enforced => Volatile.Read(ref _enforced) == 1;

    /// <summary>True when requests must fail closed: a conflict outside Development.</summary>
    public bool RejectsRequests => Enforced && Status == ClusterTopologyStatus.Conflict;

    internal void SetEnforced(bool enforced) => Volatile.Write(ref _enforced, enforced ? 1 : 0);

    internal void Record(ClusterTopologyVerdict verdict) => Record(verdict, localNodeId: null, liveNodeIds: null);

    internal void Record(ClusterTopologyVerdict verdict, string? localNodeId, IReadOnlyList<string>? liveNodeIds)
    {
        Volatile.Write(ref _membership, new MembershipSnapshot(localNodeId, liveNodeIds ?? []));
        Volatile.Write(ref _verdict, verdict);
        Volatile.Write(ref _detectionAvailable, 1);
    }

    /// <summary>The heartbeat failed: the last verdict stays (an existing conflict is never cleared by an outage).</summary>
    internal void RecordUnavailable() => Volatile.Write(ref _detectionAvailable, 0);
}
