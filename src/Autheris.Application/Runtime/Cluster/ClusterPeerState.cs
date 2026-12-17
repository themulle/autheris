namespace Autheris.Application.Runtime.Cluster;

using System.Threading;

/// <summary>
/// The current peer detection verdict of this replica, written by <see cref="ClusterPeerDetectionService"/> and read per request by the
/// topology gate and by the health report. Before the first heartbeat the status is <see cref="ClusterTopologyStatus.Unknown"/>.
/// </summary>
public sealed class ClusterPeerState
{
    private ClusterTopologyVerdict _verdict = new(ClusterTopologyStatus.Unknown, 0);
    private int _detectionAvailable;
    private int _enforced;

    public ClusterTopologyStatus Status => Volatile.Read(ref _verdict).Status;

    /// <summary>Live replicas including this one (0 before the first heartbeat).</summary>
    public int LiveNodes => Volatile.Read(ref _verdict).LiveNodes;

    /// <summary>False when the last heartbeat failed; the status is then the last known verdict.</summary>
    public bool DetectionAvailable => Volatile.Read(ref _detectionAvailable) == 1;

    /// <summary>True outside Development: a conflict rejects requests. In Development it is logged and reported only.</summary>
    public bool Enforced => Volatile.Read(ref _enforced) == 1;

    /// <summary>True when requests must fail closed: a conflict outside Development.</summary>
    public bool RejectsRequests => Enforced && Status == ClusterTopologyStatus.Conflict;

    internal void SetEnforced(bool enforced) => Volatile.Write(ref _enforced, enforced ? 1 : 0);

    internal void Record(ClusterTopologyVerdict verdict)
    {
        Volatile.Write(ref _verdict, verdict);
        Volatile.Write(ref _detectionAvailable, 1);
    }

    /// <summary>The heartbeat failed: the last verdict stays (an existing conflict is never cleared by an outage).</summary>
    internal void RecordUnavailable() => Volatile.Write(ref _detectionAvailable, 0);
}
