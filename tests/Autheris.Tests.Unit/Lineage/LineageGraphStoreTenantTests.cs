namespace Autheris.Tests.Unit.Lineage;

using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Lineage;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Lineage;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class LineageGraphStoreTenantTests
{
    private const string Untenanted = "<untenanted>";

    private static LineageNode Node(string id, string? tenant, params string[] downstream)
        => new(id, id, LineageNodeType.Table, downstream, TenantId: tenant);

    [Fact]
    public void UpdateGraph_SecondTenant_DoesNotWipeFirstTenant()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a1", "tenant-a")]);

        store.UpdateGraph([Node("b1", "tenant-b")]);

        store.ContainsNode("a1").ShouldBeTrue();
        store.ContainsNode("b1").ShouldBeTrue();
    }

    [Fact]
    public void UpdateGraph_SameTenant_ReplacesItsNodes()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a1", "tenant-a"), Node("a2", "tenant-a")]);

        store.UpdateGraph([Node("a3", "tenant-a")]);

        store.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
    }

    [Fact]
    public void UpdateGraph_Untenanted_ReplacesWholeUntenantedGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("x1", null)]);

        store.UpdateGraph([Node("x2", null)]);

        store.ContainsNode("x1").ShouldBeFalse();
        store.ContainsNode("x2").ShouldBeTrue();
    }

    [Fact]
    public void UpstreamIndex_ListsParentsOfTheSameTenant()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "tenant-a", "s.stg.b"), Node("s.raw.c", "tenant-a", "s.stg.b"), Node("s.stg.b", "tenant-a")]);

        store.GetUpstreamNodeIds("s.stg.b").OrderBy(x => x).ShouldBe(["s.raw.a", "s.raw.c"]);
        store.GetUpstreamNodeIds("s.raw.a").ShouldBeEmpty();
        store.GetUpstreamNodeIds("s.unknown.x").ShouldBeEmpty();
    }

    [Fact]
    public void UpstreamIndex_NeverCrossesTenants()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a.dbo.orders", "tenant-a")]);

        // Tenant B's manifest names tenant A's dataset as its downstream.
        store.UpdateGraph([Node("b.dbo.feed", "tenant-b", "a.dbo.orders")]);

        store.GetUpstreamNodeIds("a.dbo.orders").ShouldBeEmpty();
        ((ILineageGraphStore)new DefaultUpstreamStore(store)).GetUpstreamNodeIds("a.dbo.orders").ShouldBeEmpty();
    }

    [Fact]
    public void UpstreamIndex_FollowsAReplacedTenantGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "tenant-a", "s.stg.b"), Node("s.stg.b", "tenant-a")]);

        store.UpdateGraph([Node("s.raw.z", "tenant-a", "s.stg.b"), Node("s.stg.b", "tenant-a")]);

        store.GetUpstreamNodeIds("s.stg.b").ShouldBe(["s.raw.z"]);
    }

    [Fact]
    public async Task RestoredGraph_AfterRestart_ServesLineageWithTenant()
    {
        var repository = new InMemoryLineageGraphRepository();
        var before = new LineageGraphStore(repository);
        await before.UpdateGraphAsync([Node("s.raw.a", "tenant-a", "s.stg.b"), Node("s.stg.b", "tenant-a")]);
        await before.UpdateGraphAsync([Node("b.dbo.feed", "tenant-b")]);

        // A new process: an empty store restored from the durable graph.
        var after = new LineageGraphStore(repository);
        await after.RestoreAsync();

        after.GetNode("s.stg.b")!.TenantId.ShouldBe("tenant-a");
        after.GetNode("b.dbo.feed")!.TenantId.ShouldBe("tenant-b");
        after.GetUpstreamNodeIds("s.stg.b").ShouldBe(["s.raw.a"]);
    }

    [Fact]
    public async Task UpdateGraphAsync_PersistsPerTenantGroup_AndReplacesOnlyThatGroup()
    {
        var repository = new InMemoryLineageGraphRepository();
        var store = new LineageGraphStore(repository);
        await store.UpdateGraphAsync([Node("a1", "Tenant-A"), Node("x1", null)]);
        await store.UpdateGraphAsync([Node("a2", "tenant-a")]);

        repository.Graphs.Keys.OrderBy(k => k, System.StringComparer.Ordinal).ShouldBe([Untenanted, "tenant-a"]);
        repository.Graphs["tenant-a"].Select(n => n.Id).ShouldBe(["a2"]);
        repository.Graphs[Untenanted].Select(n => n.Id).ShouldBe(["x1"]);
    }

    [Fact]
    public async Task UpdateGraphAsync_FailedPersist_LeavesTheGraphUnchanged()
    {
        var repository = new InMemoryLineageGraphRepository();
        var store = new LineageGraphStore(repository);
        await store.UpdateGraphAsync([Node("a1", "tenant-a")]);
        repository.FailWrites = true;

        await Should.ThrowAsync<System.InvalidOperationException>(() => store.UpdateGraphAsync([Node("a2", "tenant-a")]));

        store.ContainsNode("a1").ShouldBeTrue();
        store.ContainsNode("a2").ShouldBeFalse();
    }

    [Fact]
    public async Task RestoreAsync_LoadFailure_LeavesTheGraphEmpty()
    {
        var repository = new InMemoryLineageGraphRepository { FailReads = true };
        var store = new LineageGraphStore(repository);

        (await store.RestoreAsync()).ShouldBeFalse();

        store.Count.ShouldBe(0);
    }

    [Fact]
    public async Task RestoreAsync_DoesNotOverwriteAGraphIngestedMeanwhile()
    {
        var repository = new InMemoryLineageGraphRepository();
        await repository.ReplaceTenantGraphAsync("tenant-a", [Node("old", "tenant-a")]);
        var store = new LineageGraphStore(repository);
        store.UpdateGraph([Node("new", "tenant-a")]);

        await store.RestoreAsync();

        store.ContainsNode("new").ShouldBeTrue();
        store.ContainsNode("old").ShouldBeFalse();
    }

    [Fact]
    public async Task ReloadIfChangedAsync_TwoReplicasOverOneRepository_Converge()
    {
        var repository = new InMemoryLineageGraphRepository();
        var replicaA = new LineageGraphStore(repository);
        var replicaB = new LineageGraphStore(repository);
        (await replicaB.RestoreAsync()).ShouldBeTrue();

        await replicaA.UpdateGraphAsync([Node("a1", "tenant-a", "a2"), Node("a2", "tenant-a")]);

        (await replicaB.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaB.ContainsNode("a1").ShouldBeTrue();
        replicaB.GetUpstreamNodeIds("a2").ShouldBe(["a1"]);
        (await replicaB.ReloadIfChangedAsync()).ShouldBeFalse("the version did not move");

        // A replace on replica B removes a node; replica A follows.
        await replicaB.UpdateGraphAsync([Node("a3", "tenant-a")]);
        (await replicaA.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaA.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
        replicaB.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
    }

    [Fact]
    public async Task ReloadIfChangedAsync_KeepsOtherTenantGroupsApart()
    {
        var repository = new InMemoryLineageGraphRepository();
        var replicaA = new LineageGraphStore(repository);
        var replicaB = new LineageGraphStore(repository);
        await replicaA.UpdateGraphAsync([Node("a1", "tenant-a", "b1")]);
        await replicaA.UpdateGraphAsync([Node("b1", "tenant-b")]);

        (await replicaB.ReloadIfChangedAsync()).ShouldBeTrue();

        replicaB.Count.ShouldBe(2);
        replicaB.GetUpstreamNodeIds("b1").ShouldBeEmpty("an edge never crosses tenant groups after a reload");
    }

    [Fact]
    public async Task ReloadIfChangedAsync_WithoutPersistedGraph_KeepsTheInMemoryGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a1", "tenant-a")]);

        (await store.ReloadIfChangedAsync()).ShouldBeFalse();

        store.ContainsNode("a1").ShouldBeTrue();
    }

    [Fact]
    public async Task ReloadIfChangedAsync_LocalIngestionDuringTheLoad_Wins()
    {
        var repository = new InMemoryLineageGraphRepository();
        await repository.ReplaceTenantGraphAsync("tenant-a", [Node("stale", "tenant-a")]);
        var store = new LineageGraphStore(repository);
        repository.OnLoad = () => store.UpdateGraph([Node("fresh", "tenant-a")]);

        (await store.ReloadIfChangedAsync()).ShouldBeFalse();
        store.ContainsNode("fresh").ShouldBeTrue();
        store.ContainsNode("stale").ShouldBeFalse();

        repository.OnLoad = null;
        (await store.ReloadIfChangedAsync()).ShouldBeTrue("the skipped version is loaded on the next poll");
    }

    [Fact]
    public async Task Reload_failure_keeps_the_current_graph()
    {
        var repository = new InMemoryLineageGraphRepository();
        var store = new LineageGraphStore(repository);
        await store.UpdateGraphAsync([Node("a1", "tenant-a")]);
        await repository.ReplaceTenantGraphAsync("tenant-b", [Node("b1", "tenant-b")]);
        repository.FailReads = true;

        await Should.ThrowAsync<System.InvalidOperationException>(() => store.ReloadIfChangedAsync());
        var service = new LineageGraphRestoreService(store, Microsoft.Extensions.Logging.Abstractions.NullLogger<LineageGraphRestoreService>.Instance);
        (await service.PollOnceAsync(failing: false, CancellationToken.None)).ShouldBeTrue("a failed poll is reported and retried");

        store.ContainsNode("a1").ShouldBeTrue();
        store.ContainsNode("b1").ShouldBeFalse();

        repository.FailReads = false;
        (await service.PollOnceAsync(failing: true, CancellationToken.None)).ShouldBeFalse();
        store.ContainsNode("b1").ShouldBeTrue();
    }

    /// <summary>Issue #1818 (GOV2-2): two tenants that ingest the same catalog table each keep their node, whatever the ingest order.</summary>
    [Fact]
    public void SharedTableId_EachTenantKeepsItsNode_LiveIngest()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("src.raw.t", "tenant-a", "src.mart.a"), Node("src.mart.a", "tenant-a")]);
        store.UpdateGraph([Node("src.raw.t", "tenant-b", "src.mart.b"), Node("src.mart.b", "tenant-b")]);

        store.Count.ShouldBe(4);
        store.GetNode("src.raw.t", "tenant-a")!.DownstreamNodeIds.ShouldBe(["src.mart.a"]);
        store.GetNode("src.raw.t", "TENANT-B")!.DownstreamNodeIds.ShouldBe(["src.mart.b"]);
        store.GetNode("src.raw.t", "tenant-c").ShouldBeNull("another tenant never sees a tenant's node");
        store.GetUpstreamNodeIds("src.mart.a", "tenant-a").ShouldBe(["src.raw.t"]);
        store.GetUpstreamNodeIds("src.mart.b", "tenant-b").ShouldBe(["src.raw.t"]);
        store.GetUpstreamNodeIds("src.mart.b", "tenant-a").ShouldBeEmpty();

        // A re-ingest of tenant A replaces only tenant A's node.
        store.UpdateGraph([Node("src.raw.t", "tenant-a")]);
        store.GetNode("src.raw.t", "tenant-a")!.DownstreamNodeIds.ShouldBeEmpty();
        store.GetNode("src.raw.t", "tenant-b")!.DownstreamNodeIds.ShouldBe(["src.mart.b"]);
    }

    /// <summary>Issue #1818 (GOV2-2): a restart restores both tenants' nodes of a shared table id, like the live graph had them.</summary>
    [Fact]
    public async Task SharedTableId_RestoreAndReload_MatchLiveIngest()
    {
        var repository = new InMemoryLineageGraphRepository();
        var live = new LineageGraphStore(repository);
        await live.UpdateGraphAsync([Node("src.raw.t", "tenant-b", "src.mart.b"), Node("src.mart.b", "tenant-b")]);
        await live.UpdateGraphAsync([Node("src.raw.t", "tenant-a", "src.mart.a"), Node("src.mart.a", "tenant-a")]);

        var restarted = new LineageGraphStore(repository);
        (await restarted.RestoreAsync()).ShouldBeTrue();
        var replica = new LineageGraphStore(repository);
        (await replica.ReloadIfChangedAsync()).ShouldBeTrue();

        foreach (var store in new[] { live, restarted, replica })
        {
            store.Count.ShouldBe(4);
            store.GetNode("src.raw.t", "tenant-a")!.DownstreamNodeIds.ShouldBe(["src.mart.a"]);
            store.GetNode("src.raw.t", "tenant-b")!.DownstreamNodeIds.ShouldBe(["src.mart.b"]);
            store.GetNode("src.raw.t")!.TenantId.ShouldBe("tenant-a", "the unscoped lookup is deterministic (lowest tenant group), not ingest order");
        }
    }

    /// <summary>Issue #1818 (GOV2-2): a tenant-scoped lookup falls back to the untenanted node, and the untenanted node wins unscoped.</summary>
    [Fact]
    public void ScopedLookup_FallsBackToTheUntenantedNode()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("src.raw.t", null, "src.mart.x"), Node("src.mart.x", null)]);
        store.UpdateGraph([Node("src.raw.t", "tenant-a")]);

        store.GetNode("src.raw.t", "tenant-a")!.TenantId.ShouldBe("tenant-a");
        store.GetNode("src.raw.t", "tenant-b")!.TenantId.ShouldBeNull();
        store.GetNode("src.raw.t", null)!.TenantId.ShouldBeNull();
        store.GetNode("src.raw.t")!.TenantId.ShouldBeNull();
        store.GetUpstreamNodeIds("src.mart.x", "tenant-b").ShouldBe(["src.raw.t"]);
    }

    /// <summary>A store that relies on the default (scanning) upstream lookup of the interface.</summary>
    private sealed class DefaultUpstreamStore(LineageGraphStore inner) : ILineageGraphStore
    {
        public LineageNode? GetNode(string nodeId) => inner.GetNode(nodeId);
        public bool ContainsNode(string nodeId) => inner.ContainsNode(nodeId);
        public void UpdateGraph(IEnumerable<LineageNode> nodes) => inner.UpdateGraph(nodes);
        public IReadOnlyCollection<LineageNode> GetAllNodes() => inner.GetAllNodes();
        public int Count => inner.Count;
    }

    private sealed class InMemoryLineageGraphRepository : ILineageGraphRepository
    {
        public Dictionary<string, IReadOnlyCollection<LineageNode>> Graphs { get; } = new(System.StringComparer.Ordinal);
        private long _version;

        public bool FailWrites { get; set; }
        public bool FailReads { get; set; }
        public System.Action? OnLoad { get; set; }

        public Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default)
        {
            if (FailReads)
            {
                throw new System.InvalidOperationException("governance database unavailable");
            }

            var nodes = Graphs.Values.SelectMany(g => g).ToList();
            OnLoad?.Invoke();
            return Task.FromResult<IReadOnlyList<LineageNode>>(nodes);
        }

        public Task<long> GetGraphVersionAsync(CancellationToken ct = default) =>
            FailReads
                ? throw new System.InvalidOperationException("governance database unavailable")
                : Task.FromResult(_version);

        public Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
        {
            if (FailWrites)
            {
                throw new System.InvalidOperationException("governance database unavailable");
            }

            Graphs[tenantId ?? Untenanted] = nodes.ToList();
            _version++;
            return Task.CompletedTask;
        }
    }
}
