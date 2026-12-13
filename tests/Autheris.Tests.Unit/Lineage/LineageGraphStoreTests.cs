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
public sealed class LineageGraphStoreTests
{
    private static LineageNode Node(string id, params string[] downstream)
        => new(id, id, LineageNodeType.Table, downstream);

    [Fact]
    public void UpdateGraph_ReplacesTheWholeGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a1"), Node("a2")]);

        store.UpdateGraph([Node("a3")]);

        store.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
        store.ContainsNode("a1").ShouldBeFalse();
    }

    [Fact]
    public void UpstreamIndex_ListsParents()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "s.stg.b"), Node("s.raw.c", "s.stg.b"), Node("s.stg.b")]);

        store.GetUpstreamNodeIds("s.stg.b").OrderBy(x => x).ShouldBe(["s.raw.a", "s.raw.c"]);
        store.GetUpstreamNodeIds("s.raw.a").ShouldBeEmpty();
        store.GetUpstreamNodeIds("s.unknown.x").ShouldBeEmpty();
    }

    [Fact]
    public void UpstreamIndex_FollowsAReplacedGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("s.raw.a", "s.stg.b"), Node("s.stg.b")]);

        store.UpdateGraph([Node("s.raw.z", "s.stg.b"), Node("s.stg.b")]);

        store.GetUpstreamNodeIds("s.stg.b").ShouldBe(["s.raw.z"]);
    }

    [Fact]
    public async Task RestoredGraph_AfterRestart_ServesLineage()
    {
        var repository = new InMemoryLineageGraphRepository();
        var before = new LineageGraphStore(repository);
        await before.UpdateGraphAsync([Node("s.raw.a", "s.stg.b"), Node("s.stg.b")]);

        // A new process: an empty store restored from the durable graph.
        var after = new LineageGraphStore(repository);
        (await after.RestoreAsync()).ShouldBeTrue();

        after.ContainsNode("s.raw.a").ShouldBeTrue();
        after.GetUpstreamNodeIds("s.stg.b").ShouldBe(["s.raw.a"]);
    }

    [Fact]
    public async Task UpdateGraphAsync_PersistsTheWholeGraph()
    {
        var repository = new InMemoryLineageGraphRepository();
        var store = new LineageGraphStore(repository);
        await store.UpdateGraphAsync([Node("a1"), Node("x1")]);

        await store.UpdateGraphAsync([Node("a2")]);

        repository.Graph.Select(n => n.Id).ShouldBe(["a2"]);
        store.GetAllNodes().Select(n => n.Id).ShouldBe(["a2"]);
    }

    [Fact]
    public async Task UpdateGraphAsync_FailedPersist_LeavesTheGraphUnchanged()
    {
        var repository = new InMemoryLineageGraphRepository();
        var store = new LineageGraphStore(repository);
        await store.UpdateGraphAsync([Node("a1")]);
        repository.FailWrites = true;

        await Should.ThrowAsync<System.InvalidOperationException>(() => store.UpdateGraphAsync([Node("a2")]));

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
        await repository.ReplaceGraphAsync([Node("old")]);
        var store = new LineageGraphStore(repository);
        store.UpdateGraph([Node("new")]);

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

        await replicaA.UpdateGraphAsync([Node("a1", "a2"), Node("a2")]);

        (await replicaB.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaB.ContainsNode("a1").ShouldBeTrue();
        replicaB.GetUpstreamNodeIds("a2").ShouldBe(["a1"]);
        (await replicaB.ReloadIfChangedAsync()).ShouldBeFalse("the version did not move");

        // A replace on replica B removes a node; replica A follows.
        await replicaB.UpdateGraphAsync([Node("a3")]);
        (await replicaA.ReloadIfChangedAsync()).ShouldBeTrue();
        replicaA.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
        replicaB.GetAllNodes().Select(n => n.Id).ShouldBe(["a3"]);
    }

    [Fact]
    public async Task ReloadIfChangedAsync_WithoutPersistedGraph_KeepsTheInMemoryGraph()
    {
        var store = new LineageGraphStore();
        store.UpdateGraph([Node("a1")]);

        (await store.ReloadIfChangedAsync()).ShouldBeFalse();

        store.ContainsNode("a1").ShouldBeTrue();
    }

    [Fact]
    public async Task ReloadIfChangedAsync_LocalIngestionDuringTheLoad_Wins()
    {
        var repository = new InMemoryLineageGraphRepository();
        await repository.ReplaceGraphAsync([Node("stale")]);
        var store = new LineageGraphStore(repository);
        repository.OnLoad = () => store.UpdateGraph([Node("fresh")]);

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
        await store.UpdateGraphAsync([Node("a1")]);

        // Another replica replaces the persisted graph.
        await repository.ReplaceGraphAsync([Node("b1")]);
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

    private sealed class InMemoryLineageGraphRepository : ILineageGraphRepository
    {
        private long _version;

        public IReadOnlyCollection<LineageNode> Graph { get; private set; } = [];

        public bool FailWrites { get; set; }

        public bool FailReads { get; set; }

        public System.Action? OnLoad { get; set; }

        public Task<IReadOnlyList<LineageNode>> LoadAllAsync(CancellationToken ct = default)
        {
            if (FailReads)
            {
                throw new System.InvalidOperationException("governance database unavailable");
            }

            var nodes = Graph.ToList();
            OnLoad?.Invoke();
            return Task.FromResult<IReadOnlyList<LineageNode>>(nodes);
        }

        public Task<long> GetGraphVersionAsync(CancellationToken ct = default) =>
            FailReads
                ? throw new System.InvalidOperationException("governance database unavailable")
                : Task.FromResult(_version);

        public Task ReplaceGraphAsync(IReadOnlyCollection<LineageNode> nodes, CancellationToken ct = default)
        {
            if (FailWrites)
            {
                throw new System.InvalidOperationException("governance database unavailable");
            }

            Graph = nodes.ToList();
            _version++;
            return Task.CompletedTask;
        }
    }
}
