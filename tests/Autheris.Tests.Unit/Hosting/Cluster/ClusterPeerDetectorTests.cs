namespace Autheris.Tests.Unit.Hosting.Cluster;

using System;
using System.Linq;
using Autheris.Application.Runtime.Cluster;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: evaluation of one heartbeat membership read.</summary>
public sealed class ClusterPeerDetectorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Grace = ClusterPeerDetector.RolloutGrace(60);

    internal static ClusterMembership Membership(TimeSpan selfAge, params TimeSpan[] peerAges) =>
        new(
            new ClusterNodeHeartbeat("self", "self-host", Now - selfAge, Now, SharedState: false),
            peerAges.Select((age, i) => new ClusterNodeHeartbeat($"peer{i}", $"peer-host-{i}", Now - age, Now - TimeSpan.FromSeconds(5), SharedState: false)).ToList());

    [Fact]
    public void No_peer_is_a_single_node()
    {
        var verdict = ClusterPeerDetector.Evaluate(Membership(TimeSpan.FromHours(1)), sharedState: false, atStartup: false, Grace);

        verdict.ShouldBe(new ClusterTopologyVerdict(ClusterTopologyStatus.SingleNode, 1));
    }

    [Fact]
    public void Peers_with_shared_state_are_a_cluster_and_never_a_conflict()
    {
        var verdict = ClusterPeerDetector.Evaluate(
            Membership(TimeSpan.FromDays(1), TimeSpan.FromDays(1), TimeSpan.FromDays(2)), sharedState: true, atStartup: true, Grace);

        verdict.ShouldBe(new ClusterTopologyVerdict(ClusterTopologyStatus.Clustered, 3));
    }

    [Fact]
    public void A_new_replica_next_to_the_one_it_replaces_is_a_rollout_overlap()
    {
        // The old pod runs for days; the new one started a minute ago: the overlap began when the new one started.
        var verdict = ClusterPeerDetector.Evaluate(
            Membership(TimeSpan.FromMinutes(1), TimeSpan.FromDays(3)), sharedState: false, atStartup: false, Grace);

        verdict.ShouldBe(new ClusterTopologyVerdict(ClusterTopologyStatus.RolloutOverlap, 2));
    }

    [Fact]
    public void The_old_replica_sees_the_same_overlap_as_the_new_one()
    {
        var verdict = ClusterPeerDetector.Evaluate(
            Membership(TimeSpan.FromDays(3), TimeSpan.FromMinutes(1)), sharedState: false, atStartup: false, Grace);

        verdict.Status.ShouldBe(ClusterTopologyStatus.RolloutOverlap);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Overlap_beyond_rollout_grace_without_shared_state_is_a_conflict()
    {
        var beyond = Grace + TimeSpan.FromSeconds(1);

        ClusterPeerDetector.Evaluate(Membership(beyond, TimeSpan.FromDays(3)), sharedState: false, atStartup: false, Grace)
            .ShouldBe(new ClusterTopologyVerdict(ClusterTopologyStatus.Conflict, 2));
        ClusterPeerDetector.Evaluate(Membership(TimeSpan.FromDays(3), beyond), sharedState: false, atStartup: false, Grace)
            .Status.ShouldBe(ClusterTopologyStatus.Conflict);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Two_peers_at_startup_without_shared_state_are_a_conflict_at_once()
    {
        var verdict = ClusterPeerDetector.Evaluate(
            Membership(TimeSpan.Zero, TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(20)), sharedState: false, atStartup: true, Grace);

        verdict.ShouldBe(new ClusterTopologyVerdict(ClusterTopologyStatus.Conflict, 3));
    }

    [Fact]
    public void Two_young_peers_after_startup_wait_for_the_rollout_grace()
    {
        var verdict = ClusterPeerDetector.Evaluate(
            Membership(TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(20)), sharedState: false, atStartup: false, Grace);

        verdict.Status.ShouldBe(ClusterTopologyStatus.RolloutOverlap);
    }

    [Fact]
    public void Rollout_grace_covers_termination_startup_allowance_and_liveness()
    {
        ClusterPeerDetector.RolloutGrace(60).ShouldBe(TimeSpan.FromSeconds(60) + ClusterPeerDetector.RolloutStartupAllowance + ClusterPeerDetector.Liveness);
        ClusterPeerDetector.RolloutGrace(-5).ShouldBe(ClusterPeerDetector.RolloutStartupAllowance + ClusterPeerDetector.Liveness);
    }
}
