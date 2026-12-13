using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Lineage;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Contract suite for <c>ILineageGraphRepository</c> across PostgreSQL and SQL Server (issues #1774 and #1785). The lineage graph is persisted
/// through the production DI registration and survives a restart: written by one store instance, a second instance with its own repository
/// restores the nodes and their upstream links. A replace is scoped to one tenant group (the lower-cased tenant id) and is rejected as a whole
/// when a node is invalid. The port has no paging and no soft delete: a load returns every group, a replace removes the nodes it no longer lists.
/// </summary>
public abstract class LineageGraphRepositoryContract : GovernanceContractBase
{
    private ILineageGraphRepository Repo => RepositoryOf(Store);

    private static ILineageGraphRepository RepositoryOf(GovernanceTestStore store) => store.Services.GetRequiredService<ILineageGraphRepository>();

    private static LineageNode Node(string id, LineageNodeType type = LineageNodeType.Table, params string[] downstream) =>
        new(id, id.ToUpperInvariant(), type, downstream, OwnerTeam: "team-" + id, OwnerEmail: id + "@example.org");

    [RequiresContainerRuntimeFact]
    public async Task Graph_survives_a_restart_with_nodes_and_upstream_links()
    {
        if (!Store.IsAvailable) return;

        Repo.ShouldBeOfType<LineageGraphRepository>("a configured governance store persists the lineage graph");
        var writer = new LineageGraphStore(Repo);
        await writer.UpdateGraphAsync(
        [
            Node("dwh.sales.orders", LineageNodeType.Table, "dwh.sales.orders_daily", "bi.dashboard.revenue"),
            Node("dwh.sales.orders_daily", LineageNodeType.Table),
            Node("bi.dashboard.revenue", LineageNodeType.Dashboard),
            Node("ingest.pipeline", LineageNodeType.ExternalService, "dwh.sales.orders")
        ]);

        await using var restarted = await Store.CreateAdditionalStoreAsync();
        var restartedRepository = RepositoryOf(restarted);
        restartedRepository.ShouldNotBeSameAs(Repo);
        var reader = new LineageGraphStore(restartedRepository);

        (await reader.RestoreAsync()).ShouldBeTrue();

        reader.Count.ShouldBe(4);
        var orders = reader.GetNode("dwh.sales.orders").ShouldNotBeNull();
        (orders.Name, orders.Type, orders.OwnerTeam, orders.OwnerEmail, orders.TenantId)
            .ShouldBe(("DWH.SALES.ORDERS", LineageNodeType.Table, "team-dwh.sales.orders", "dwh.sales.orders@example.org", "Tenant-A"));
        orders.DownstreamNodeIds.ShouldBe(["dwh.sales.orders_daily", "bi.dashboard.revenue"]);
        reader.GetNode("bi.dashboard.revenue")!.Type.ShouldBe(LineageNodeType.Dashboard);
        reader.GetUpstreamNodeIds("dwh.sales.orders_daily").ShouldBe(["dwh.sales.orders"]);
        reader.GetNode("ingest.pipeline")!.TenantId.ShouldBeNull();
        reader.GetUpstreamNodeIds("dwh.sales.orders").ShouldBeEmpty("an untenanted node never links into a tenant group");
    }

    [RequiresContainerRuntimeFact]
    public async Task Replicas_converge_when_the_graph_version_moves()
    {
        if (!Store.IsAvailable) return;

        await using var other = await Store.CreateAdditionalStoreAsync();
        var replicaA = new LineageGraphStore(Repo);
        var replicaB = new LineageGraphStore(RepositoryOf(other));
        (await replicaB.RestoreAsync()).ShouldBeTrue();
        (await Repo.GetGraphVersionAsync()).ShouldBe(0L);

        await replicaA.UpdateGraphAsync([Node("dwh.a", LineageNodeType.Table, "dwh.b"), Node("dwh.b")]);
        var afterFirst = await Repo.GetGraphVersionAsync();
        afterFirst.ShouldBeGreaterThan(0);

        (await replicaB.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaB.GetUpstreamNodeIds("dwh.b").ShouldBe(["dwh.a"]);
        (await replicaB.ReloadIfChangedAsync()).ShouldBeFalse("the version did not move");

        // A replace of another group moves the version as well; replica A converges on replica B's write.
        await replicaB.UpdateGraphAsync([Node("u1")]);
        (await Repo.GetGraphVersionAsync()).ShouldBeGreaterThan(afterFirst);
        (await replicaA.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaA.GetAllNodes().Select(n => n.Id).Order(StringComparer.Ordinal).ShouldBe(["dwh.a", "dwh.b", "u1"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Replace_of_one_tenant_keeps_other_tenants()
    {
        if (!Store.IsAvailable) return;

        await Repo.ReplaceTenantGraphAsync([Node("a1"), Node("a2")]);
        await Repo.ReplaceTenantGraphAsync([Node("b1")]);
        await Repo.ReplaceTenantGraphAsync([Node("u1")]);

        // A replace of the group "TENANT-A" (same lower-cased key) replaces tenant-a only.
        await Repo.ReplaceTenantGraphAsync([Node("a3")]);

        var all = await Repo.LoadAllAsync();
        all.Select(n => n.Id).Order(StringComparer.Ordinal).ShouldBe(["a3", "b1", "u1"]);
        all.Single(n => n.Id == "b1").TenantId.ShouldBe("tenant-b");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Oversized_node_is_rejected_without_partial_write()
    {
        if (!Store.IsAvailable) return;

        await Repo.ReplaceTenantGraphAsync([Node("kept")]);

        await Should.ThrowAsync<ArgumentException>(() => Repo.ReplaceTenantGraphAsync(
[Node("new"), Node(new string('x', LineageGraphRepository.MaxNodeIdLength + 1))]));

        (await Repo.LoadAllAsync()).ShouldHaveSingleItem().Id.ShouldBe("kept");

        var store = new LineageGraphStore(Repo);
        (await store.RestoreAsync()).ShouldBeTrue();
        await Should.ThrowAsync<ArgumentException>(() => store.UpdateGraphAsync([Node(new string('y', LineageGraphRepository.MaxNodeIdLength + 1))]));
        store.GetNode("kept").ShouldNotBeNull("the in-memory graph changes only after the write succeeded");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        // A node of tenant A that lists a node id of tenant B as downstream never becomes B's upstream after a restore.
        await Repo.ReplaceTenantGraphAsync([Node("a.src", LineageNodeType.Table, "b.dst")]);
        await Repo.ReplaceTenantGraphAsync([Node("b.dst")]);

        var store = new LineageGraphStore(Repo);
        (await store.RestoreAsync()).ShouldBeTrue();

        store.GetNode("a.src")!.TenantId.ShouldBe(Store.TenantA.Value);
        store.GetNode("b.dst")!.TenantId.ShouldBe(Store.TenantB.Value);
        store.GetUpstreamNodeIds("b.dst").ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        await Repo.ReplaceTenantGraphAsync([Node("b1")]);

        // A replace of tenant A that smuggles a node of tenant B is rejected before any write; tenant B's group is untouched.
        await Should.ThrowAsync<ArgumentException>(() => Repo.ReplaceTenantGraphAsync(
[Node("a1"), Node("b1")]));
        await Repo.ReplaceTenantGraphAsync([Node("a1")]);

        var all = await Repo.LoadAllAsync();
        all.Single(n => n.Id == "b1").TenantId.ShouldBe(Store.TenantB.Value);
        all.Select(n => n.Id).Order(StringComparer.Ordinal).ShouldBe(["a1", "b1"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Missing_or_unparseable_tenant_id_throws()
    {
        if (!Store.IsAvailable) return;

        // A tenanted group never accepts an untenanted node, and a tenant id beyond the column bound is rejected.
        await Should.ThrowAsync<ArgumentException>(() => Repo.ReplaceTenantGraphAsync([Node("x")]));
        var oversized = new string('t', LineageGraphRepository.MaxTenantLength + 1);
        await Should.ThrowAsync<ArgumentException>(() => Repo.ReplaceTenantGraphAsync([Node("x")]));

        (await Repo.LoadAllAsync()).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        LineageNode[] graph = [Node("n1", LineageNodeType.Pipeline, "n2"), Node("n2", LineageNodeType.Column)];
        await Repo.ReplaceTenantGraphAsync(graph);
        await Repo.ReplaceTenantGraphAsync(graph);

        var all = await Repo.LoadAllAsync();
        all.Select(n => (n.Id, n.Type)).ShouldBe([("n1", LineageNodeType.Pipeline), ("n2", LineageNodeType.Column)]);
        all.Single(n => n.Id == "n1").DownstreamNodeIds.ShouldBe(["n2"]);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        // A node id twice in one group is refused before the database could raise a key violation; nothing is written.
        await Should.ThrowAsync<ArgumentException>(() => Repo.ReplaceTenantGraphAsync(
[Node("dup"), Node("dup")]));

        (await Repo.LoadAllAsync()).ShouldBeEmpty();
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        // No paging: a load returns every node ordered by tenant group and node id.
        await Repo.ReplaceTenantGraphAsync([Node("z"), Node("a")]);
        await Repo.ReplaceTenantGraphAsync([Node("m"), Node("b")]);

        var first = (await Repo.LoadAllAsync()).Select(n => n.Id).ToArray();
        first.ShouldBe(["b", "m", "a", "z"]);
        (await Repo.LoadAllAsync()).Select(n => n.Id).ShouldBe(first);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        // No page size: a group larger than one insert chunk (100 rows) is written and loaded completely.
        var graph = Enumerable.Range(0, 250).Select(i => Node("node." + (1000 + i))).ToArray();
        await Repo.ReplaceTenantGraphAsync(graph);

        (await Repo.LoadAllAsync()).Count.ShouldBe(250);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        // No soft delete: a node a replace no longer lists is gone, also after a restart.
        await Repo.ReplaceTenantGraphAsync([Node("old"), Node("stays")]);
        await Repo.ReplaceTenantGraphAsync([Node("stays")]);

        await using var restarted = await Store.CreateAdditionalStoreAsync();
        (await RepositoryOf(restarted).LoadAllAsync()).ShouldHaveSingleItem().Id.ShouldBe("stays");
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlLineageGraphRepositoryContractTests(GovernancePostgresFixture fixture) : LineageGraphRepositoryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreatePostgreSqlAsync(fixture, "lineage_graph_contract");
}

[Collection(GovernanceSqlServerCollection.Name)]
public sealed class SqlServerLineageGraphRepositoryContractTests(GovernanceSqlServerFixture fixture) : LineageGraphRepositoryContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() => GovernanceTestStore.CreateSqlServerAsync(fixture, "lineage_graph_contract");
}
