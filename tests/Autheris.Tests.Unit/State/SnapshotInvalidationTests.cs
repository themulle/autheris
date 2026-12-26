using Autheris.Application.Catalog;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.TrustedDocuments;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Shouldly;

namespace Autheris.Tests.Unit.State;

/// <summary>
/// A write on this node is visible to every request that starts after it: while the snapshot is loaded again nobody gets the previous one, and
/// a write during the load is not lost.
/// </summary>
[Trait("Category", "Security")]
public sealed class SnapshotInvalidationTests
{
    private readonly GatedStore _store = new();

    [Theory]
    [InlineData("row policies")]
    [InlineData("caller attributes")]
    [InlineData("trusted documents")]
    [InlineData("data contracts")]
    public async Task Request_during_the_reload_waits_for_the_new_snapshot(string kind)
    {
        var (read, invalidate) = Provider(kind);
        (await read()).ShouldBe(1);
        _store.Generation = 2;
        invalidate();
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = read();
        first.IsCompleted.ShouldBeFalse("it loads");

        var second = read();
        _store.Gate.SetResult();

        (await second).ShouldBe(2);
        (await first).ShouldBe(2);
    }

    [Theory]
    [InlineData("row policies")]
    [InlineData("caller attributes")]
    [InlineData("trusted documents")]
    [InlineData("data contracts")]
    public async Task Write_during_the_reload_is_loaded_by_the_next_request(string kind)
    {
        var (read, invalidate) = Provider(kind);
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = read();
        _store.LoadedBeforeTheGate = 1;
        _store.Generation = 2;
        invalidate();
        _store.Gate.SetResult();
        (await first).ShouldBe(1);

        _store.LoadedBeforeTheGate = null;
        (await read()).ShouldBe(2);
        var loads = _store.Loads;
        (await read()).ShouldBe(2);
        _store.Loads.ShouldBe(loads, "nothing is loaded without a write");
    }

    [Fact]
    public async Task Failed_flush_during_a_catalog_repair_stays_marked()
    {
        var dirty = new CatalogDirtyFlag();
        dirty.MarkDirty();
        var flusher = NullFake.Create<ICatalogVersionFlusher>((_, _) =>
        {
            if (_store.Loads++ == 0)
            {
                dirty.MarkDirty(); // another write could not announce its change
            }

            return Task.CompletedTask;
        });
        var service = new CatalogSnapshotBackgroundService(NullFake.Create<ICatalogSnapshotProvider>(), dirtyFlag: dirty, flusher: flusher);

        await service.RepairDirtyCatalogVersionAsync(CancellationToken.None);
        dirty.IsDirty.ShouldBeTrue();
        await service.RepairDirtyCatalogVersionAsync(CancellationToken.None);
        dirty.IsDirty.ShouldBeFalse();
    }

    private (Func<Task<long>> Read, Action Invalidate) Provider(string kind)
    {
        switch (kind)
        {
            case "row policies":
                var filters = new VirtualFilterSnapshotProvider(
                    NullFake.Create<IVirtualFilterRepository>((m, _) => _store.Answer(m.Name, static g => new VirtualFilterSnapshot(g, [], []))),
                    InertDependency.Of<IContainerOwnership>());
                return (async () => (await filters.GetAsync()).Generation, filters.Invalidate);
            case "caller attributes":
                var attributes = new CallerAttributeRegistry(
                    NullFake.Create<ICallerAttributeRepository>((m, _) => _store.Answer(m.Name, static g => new CallerAttributeStoreSnapshot(g, [], []))));
                return (async () => (await attributes.GetAsync(CancellationToken.None)).Generation, attributes.Invalidate);
            case "data contracts":
                var contracts = new DataContractSnapshotProvider(
                    NullFake.Create<IDataContractStore>((m, _) => _store.Answer(m.Name, static g => new ContractStoreSnapshot(g, []))));
                return (async () => (await contracts.GetAsync()).Snapshot!.Generation, contracts.Invalidate);
            default:
                var documents = new TrustedDocumentAppRegistry(
                    NullFake.Create<ITrustedDocumentRepository>((m, _) => _store.Answer(m.Name, static g => new TrustedDocumentStoreSnapshot(g, []))));
                return (async () => (await documents.GetAsync(CancellationToken.None)).Generation, documents.Invalidate);
        }
    }

    [Theory]
    [InlineData("row policies")]
    [InlineData("caller attributes")]
    [InlineData("trusted documents")]
    [InlineData("data contracts")]
    public async Task Requests_that_wait_for_the_reload_share_it(string kind)
    {
        var (read, invalidate) = Provider(kind);
        await read();
        _store.Generation = 2;
        invalidate();
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reads = _store.GenerationReads;
        var waiting = Enumerable.Range(0, 20).Select(_ => read()).ToArray();
        _store.Gate.SetResult();

        (await Task.WhenAll(waiting)).ShouldAllBe(static g => g == 2);
        (_store.GenerationReads - reads).ShouldBe(1);
    }

    [Fact]
    public async Task Request_after_a_write_does_not_settle_for_the_reload_that_began_before_it()
    {
        var (read, invalidate) = Provider("data contracts");
        _store.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = read();
        // The reload may run on another thread: the write comes after it has read the first generation.
        await WaitHelper.WaitUntil(() => Volatile.Read(ref _store.Loads) == 1, TimeSpan.FromSeconds(30));
        _store.Generation = 2;
        invalidate();
        var second = read();
        _store.Gate.SetResult();

        (await first).ShouldBeOneOf(1, 2); // the first reader may resume after the second reload and then gets the newer state
        (await second).ShouldBe(2);
    }

    /// <summary>A store whose generation and snapshot reads can be held open.</summary>
    private sealed class GatedStore
    {
        public long Generation { get; set; } = 1;

        public long? LoadedBeforeTheGate { get; set; }

        public int Loads;

        public int GenerationReads { get; private set; }

        public TaskCompletionSource? Gate { get; set; }

        public object Answer<T>(string method, Func<long, T> snapshot)
        {
            if (method.StartsWith("Get", StringComparison.Ordinal) && method.EndsWith("GenerationAsync", StringComparison.Ordinal))
            {
                GenerationReads++;
                return Task.FromResult(LoadedBeforeTheGate ?? Generation);
            }

            if (!method.StartsWith("Load", StringComparison.Ordinal))
            {
                return NullFake.UseDefault;
            }

            var loading = Generation;
            Interlocked.Increment(ref Loads);
            return LoadAsync(loading);

            async Task<T> LoadAsync(long generation)
            {
                if (Gate is { } gate)
                {
                    await gate.Task;
                }

                return snapshot(generation);
            }
        }
    }
}
