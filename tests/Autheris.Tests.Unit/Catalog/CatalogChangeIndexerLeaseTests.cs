namespace Autheris.Tests.Unit.Catalog;

using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Tests.Unit.Hosting.Cluster;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: one replica sweeps the catalog change index per trigger.</summary>
public sealed class CatalogChangeIndexerLeaseTests
{
    private static async Task<int> IndexedObjectsAsync(ExternalCatalogTestHarness harness) =>
        (await harness.ChangeStore.GetObjectVersionsAsync()).Count;

    [Fact]
    public async Task A_sweep_runs_under_the_lease()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "orders", hidden: false);

        var outcome = await harness.CreateIndexer(new InMemoryClusterStateProvider()).SweepAsync();

        outcome.ShouldBe(ClusterLeaseOutcome.Ran);
        (await IndexedObjectsAsync(harness)).ShouldBe(1);
    }

    [Fact]
    public async Task A_sweep_is_skipped_while_another_replica_holds_the_lease()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "orders", hidden: false);

        var outcome = await harness.CreateIndexer(new ClusterLeaseRunnerTests.BusyClusterState()).SweepAsync();

        outcome.ShouldBe(ClusterLeaseOutcome.Busy);
        (await IndexedObjectsAsync(harness)).ShouldBe(0);
    }

    [Fact]
    public async Task An_unreachable_cluster_state_never_stops_the_change_feed()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "orders", hidden: false);

        var outcome = await harness.CreateIndexer(new ClusterLeaseRunnerTests.UnavailableClusterState()).SweepAsync();

        outcome.ShouldBe(ClusterLeaseOutcome.StateUnavailable);
        (await IndexedObjectsAsync(harness)).ShouldBe(1);
    }
}
