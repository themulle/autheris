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
        public bool FailWrites { get; set; }
        public bool FailReads { get; init; }

        public Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default) =>
            FailReads
                ? throw new System.InvalidOperationException("governance database unavailable")
                : Task.FromResult<IReadOnlyList<LineageNode>>(Graphs.Values.SelectMany(g => g).ToList());

        public Task ReplaceTenantGraphAsync(string? tenantId, IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
        {
            if (FailWrites)
            {
                throw new System.InvalidOperationException("governance database unavailable");
            }

            Graphs[tenantId ?? Untenanted] = nodes.ToList();
            return Task.CompletedTask;
        }
    }
}
