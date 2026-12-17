namespace Autheris.Tests.Unit.Hosting.Cluster;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: one unit of work under a fenced cluster lease.</summary>
public sealed class ClusterLeaseRunnerTests
{
    [Fact]
    public async Task Runs_under_the_lease_and_releases_it()
    {
        var state = new InMemoryClusterStateProvider();
        long? token = null;

        var outcome = await ClusterLeaseRunner.TryRunAsync(state, "job", TimeSpan.FromMinutes(1), (ctx, _) =>
        {
            token = ctx.FencingToken;
            return Task.CompletedTask;
        }, CancellationToken.None);

        outcome.ShouldBe(ClusterLeaseOutcome.Ran);
        token.ShouldNotBeNull();
        (await state.TryAcquireLeaseAsync("job", TimeSpan.FromMinutes(1))).ShouldNotBeNull("the lease is released after the run");
    }

    [Fact]
    public async Task A_held_lease_is_busy_and_the_work_does_not_run()
    {
        var state = new InMemoryClusterStateProvider();
        await using var held = await state.TryAcquireLeaseAsync("job", TimeSpan.FromMinutes(1));
        var ran = false;

        var outcome = await ClusterLeaseRunner.TryRunAsync(state, "job", TimeSpan.FromMinutes(1), (_, _) =>
        {
            ran = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        outcome.ShouldBe(ClusterLeaseOutcome.Busy);
        ran.ShouldBeFalse();
    }

    [Fact]
    public async Task An_unreachable_store_runs_nothing_and_reports_it()
    {
        var ran = false;

        var outcome = await ClusterLeaseRunner.TryRunAsync(new UnavailableClusterState(), "job", TimeSpan.FromMinutes(1), (_, _) =>
        {
            ran = true;
            return Task.CompletedTask;
        }, CancellationToken.None);

        outcome.ShouldBe(ClusterLeaseOutcome.StateUnavailable);
        ran.ShouldBeFalse();
    }

    /// <summary>A cluster state store whose lease and slot operations fail as unreachable.</summary>
    internal sealed class UnavailableClusterState : InMemoryClusterStateProvider, IDistributedClusterStateProvider
    {
        public new ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) =>
            throw new ClusterStateUnavailableException();

        public new ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) =>
            throw new ClusterStateUnavailableException();
    }

    /// <summary>A cluster state store in which another replica always holds the lease.</summary>
    internal sealed class BusyClusterState : InMemoryClusterStateProvider, IDistributedClusterStateProvider
    {
        public new ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) =>
            ValueTask.FromResult<IDistributedLease?>(null);
    }
}
