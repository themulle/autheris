namespace Autheris.Tests.Unit.Hosting.Cluster;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Cluster;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: heartbeat, fail-closed start and runtime verdicts of the peer detection.</summary>
public sealed class ClusterPeerDetectionServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);

    private static (ClusterPeerDetectionService Service, ClusterPeerState State, FakeRegistry Registry) Create(
        string environment = "Production", bool redis = false, TimeProvider? time = null)
    {
        var options = new GatewayOptions { Caching = new() { Redis = new() { Enabled = redis } } };
        var registry = new FakeRegistry();
        var state = new ClusterPeerState();
        var service = new ClusterPeerDetectionService(
            registry,
            state,
            Options.Create(options),
            new Autheris.Tests.Unit.Security.FakeHostEnvironment(environment),
            NullLogger<ClusterPeerDetectionService>.Instance,
            time);
        return (service, state, registry);
    }

    private static ClusterNodeHeartbeat Peer(string id, TimeSpan age) => new(id, id, Now - age, Now, SharedState: false);

    /// <summary>Runs <paramref name="start"/> while advancing the fake clock, so the startup wait elapses without real time.</summary>
    private static async Task RunWithClockAsync(Task start, Microsoft.Extensions.Time.Testing.FakeTimeProvider time)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (!start.IsCompleted && DateTime.UtcNow < deadline)
        {
            time.Advance(TimeSpan.FromSeconds(1));
            await Task.Delay(1);
        }

        await start;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Start_with_two_live_peers_without_shared_state_aborts_outside_development()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var (service, state, registry) = Create(time: time);
        registry.Peers = [Peer("peer-host-alpha", TimeSpan.FromMinutes(1)), Peer("peer-host-beta", TimeSpan.FromMinutes(2))];

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => RunWithClockAsync(service.StartAsync(CancellationToken.None), time));

        ex.Message.ShouldContain("Caching:Redis:Enabled");
        ex.Message.ShouldNotContain("peer-host", Case.Insensitive);
        state.Status.ShouldBe(ClusterTopologyStatus.Conflict);
        registry.Removed.ShouldContain(service.NodeId, "an aborted start must not stay registered as a live replica");
    }

    [Fact]
    public async Task Start_next_to_crashed_predecessors_waits_one_liveness_window_and_starts_when_their_rows_are_gone()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var (service, state, registry) = Create(time: time);
        var stale = new[] { Peer("old-a", TimeSpan.FromMinutes(1)), Peer("old-b", TimeSpan.FromMinutes(1)) };
        // the registry stops reporting the rows once their heartbeat is older than the liveness window
        registry.PeersByCall = call => call <= 2 ? stale : [];

        await RunWithClockAsync(service.StartAsync(CancellationToken.None), time);
        await service.StopAsync(CancellationToken.None);

        state.Status.ShouldBe(ClusterTopologyStatus.SingleNode);
        registry.Calls.ShouldBeGreaterThan(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Start_next_to_replicas_that_keep_their_heartbeat_still_aborts_after_the_window()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var (service, _, registry) = Create(time: time);
        registry.Peers = [Peer("live-a", TimeSpan.FromSeconds(1)), Peer("live-b", TimeSpan.FromSeconds(2))];

        await Should.ThrowAsync<InvalidOperationException>(() => RunWithClockAsync(service.StartAsync(CancellationToken.None), time));

        registry.Calls.ShouldBeGreaterThan(2, "the topology was evaluated again during the window");
        time.GetUtcNow().ShouldBeGreaterThanOrEqualTo(new Microsoft.Extensions.Time.Testing.FakeTimeProvider().GetUtcNow() + ClusterPeerDetector.Liveness);
    }

    [Fact]
    public async Task Startup_wait_is_cancellable()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var (service, _, registry) = Create(time: time);
        registry.Peers = [Peer("live-a", TimeSpan.FromSeconds(1)), Peer("live-b", TimeSpan.FromSeconds(2))];
        using var cts = new CancellationTokenSource();

        var start = service.StartAsync(cts.Token);
        await cts.CancelAsync();

        await Should.ThrowAsync<OperationCanceledException>(() => start);
        registry.Removed.ShouldContain(service.NodeId);
    }

    [Fact]
    public async Task Start_with_two_live_peers_in_development_only_reports()
    {
        var (service, state, registry) = Create(environment: "Development");
        registry.Peers = [Peer("a", TimeSpan.FromMinutes(1)), Peer("b", TimeSpan.FromMinutes(2))];

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        state.Status.ShouldBe(ClusterTopologyStatus.Conflict);
        state.Enforced.ShouldBeFalse();
        state.RejectsRequests.ShouldBeFalse();
    }

    [Fact]
    public async Task Start_with_shared_state_and_peers_is_a_cluster()
    {
        var (service, state, registry) = Create(redis: true);
        registry.Peers = [Peer("a", TimeSpan.FromMinutes(1)), Peer("b", TimeSpan.FromMinutes(2))];

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        state.Status.ShouldBe(ClusterTopologyStatus.Clustered);
        state.LiveNodes.ShouldBe(3);
        registry.LastIdentity!.SharedState.ShouldBeTrue();
    }

    [Fact]
    public async Task Runtime_conflict_rejects_requests_and_clears_when_the_peer_is_gone()
    {
        var (service, state, registry) = Create();
        registry.SelfAge = TimeSpan.FromHours(1);
        registry.Peers = [Peer("a", TimeSpan.FromHours(2))];

        (await service.BeatAsync(atStartup: false, CancellationToken.None))!.Status.ShouldBe(ClusterTopologyStatus.Conflict);
        state.RejectsRequests.ShouldBeTrue();

        registry.Peers = [];
        (await service.BeatAsync(atStartup: false, CancellationToken.None))!.Status.ShouldBe(ClusterTopologyStatus.SingleNode);
        state.RejectsRequests.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Database_failure_keeps_an_existing_conflict()
    {
        var (service, state, registry) = Create();
        registry.SelfAge = TimeSpan.FromHours(1);
        registry.Peers = [Peer("a", TimeSpan.FromHours(2))];
        await service.BeatAsync(atStartup: false, CancellationToken.None);

        registry.Failure = new InvalidOperationException("Host=db;Password=secret");
        (await service.BeatAsync(atStartup: false, CancellationToken.None)).ShouldBeNull();

        state.Status.ShouldBe(ClusterTopologyStatus.Conflict);
        state.RejectsRequests.ShouldBeTrue();
        state.DetectionAvailable.ShouldBeFalse();
    }

    [Fact]
    public async Task Database_failure_at_start_is_unknown_and_never_a_conflict()
    {
        var (service, state, registry) = Create();
        registry.Failure = new InvalidOperationException("relation \"cluster_nodes\" does not exist");

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        state.Status.ShouldBe(ClusterTopologyStatus.Unknown);
        state.RejectsRequests.ShouldBeFalse();
        state.DetectionAvailable.ShouldBeFalse();
    }

    [Fact]
    public async Task Graceful_stop_removes_the_own_row()
    {
        var (service, _, registry) = Create();

        await service.StartAsync(CancellationToken.None);
        await service.StopAsync(CancellationToken.None);

        registry.Removed.ShouldBe([service.NodeId]);
        registry.LastIdentity!.NodeId.ShouldBe(service.NodeId);
        registry.LastLiveness.ShouldBe(ClusterPeerDetector.Liveness);
    }

    private sealed class FakeRegistry : IClusterNodeRegistry
    {
        public IReadOnlyList<ClusterNodeHeartbeat> Peers { get; set; } = [];

        public TimeSpan SelfAge { get; set; }

        public Exception? Failure { get; set; }

        public ClusterNodeIdentity? LastIdentity { get; private set; }

        public TimeSpan LastLiveness { get; private set; }

        public List<string> Removed { get; } = [];

        public int Calls { get; private set; }

        public Func<int, IReadOnlyList<ClusterNodeHeartbeat>>? PeersByCall { get; set; }

        public Task<ClusterMembership> HeartbeatAsync(ClusterNodeIdentity self, TimeSpan liveness, CancellationToken ct = default)
        {
            LastIdentity = self;
            LastLiveness = liveness;
            Calls++;
            if (Failure is not null)
            {
                return Task.FromException<ClusterMembership>(Failure);
            }

            var own = new ClusterNodeHeartbeat(self.NodeId, self.NodeName, Now - SelfAge, Now, self.SharedState);
            return Task.FromResult(new ClusterMembership(own, PeersByCall?.Invoke(Calls) ?? Peers));
        }

        public Task RemoveAsync(string nodeId, CancellationToken ct = default)
        {
            Removed.Add(nodeId);
            return Task.CompletedTask;
        }
    }
}
