namespace Autheris.Tests.Unit.Governance.Contracts;

using Autheris.Application.Governance.Contracts;
using Autheris.Tests.Common.Governance;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static ContractTestSupport;

public sealed class DataContractSnapshotProviderTests
{
    private static readonly TimeSpan Poll = TimeSpan.FromSeconds(5);

    private static (InMemoryDataContractStore Store, FakeTimeProvider Time, DataContractSnapshotProvider Provider) Create()
    {
        var store = new InMemoryDataContractStore();
        var time = new FakeTimeProvider(T0);
        return (store, time, new DataContractSnapshotProvider(store, time, Poll));
    }

    [Fact]
    public async Task The_contracts_are_loaded_once_and_the_generation_is_compared_once_per_poll_interval()
    {
        var (store, time, provider) = Create();
        await store.UpsertAsync(Contract(), null);

        var first = await provider.GetAsync();
        await provider.GetAsync();
        await provider.GetAsync();

        first.Snapshot!.ByTableKey.ShouldContainKey("acme.sales.orders");
        store.FullLoads.ShouldBe(1);
        store.GenerationReads.ShouldBe(1);

        time.Advance(Poll + TimeSpan.FromMilliseconds(1));
        await provider.GetAsync();

        store.GenerationReads.ShouldBe(2);
        store.FullLoads.ShouldBe(1, "an unchanged generation does not reload the contracts");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_second_replica_sees_a_write_of_the_first_within_the_poll_interval()
    {
        var store = new InMemoryDataContractStore();
        var time = new FakeTimeProvider(T0);
        var replicaA = new DataContractSnapshotProvider(store, time, Poll);
        var replicaB = new DataContractSnapshotProvider(store, time, Poll);
        await store.UpsertAsync(Contract(enforcement: ContractEnforcement.Warn), null);
        (await replicaB.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Enforcement.ShouldBe(ContractEnforcement.Warn);

        // the first replica tightens the enforcement and sees it at once; the second compares the generation at its next poll
        await store.UpsertAsync(Contract(enforcement: ContractEnforcement.Block), null);
        replicaA.Invalidate();
        (await replicaA.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Enforcement.ShouldBe(ContractEnforcement.Block);
        (await replicaB.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Enforcement.ShouldBe(ContractEnforcement.Warn);

        time.Advance(Poll + TimeSpan.FromMilliseconds(1));

        (await replicaB.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Enforcement.ShouldBe(ContractEnforcement.Block);
    }

    [Fact]
    public async Task A_result_changes_the_generation_and_reaches_the_snapshot()
    {
        var (store, time, provider) = Create();
        var contract = Contract();
        await store.UpsertAsync(contract, null);
        (await provider.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Assertions[0].State.ShouldBe(AssertionState.Unknown);

        await store.RecordResultAsync(new ContractAssertionResult(contract.Id, "fresh", true, null, "ci", "r1", "S-1-5-21-CI", T0, T0.AddHours(1)));
        time.Advance(Poll + TimeSpan.FromMilliseconds(1));

        (await provider.GetAsync()).Snapshot!.ByTableKey["acme.sales.orders"].Assertions[0].State.ShouldBe(AssertionState.Pass);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_failed_refresh_keeps_the_last_snapshot_marked_stale_and_recovers()
    {
        var (store, time, provider) = Create();
        await store.UpsertAsync(Contract(), null);
        (await provider.GetAsync()).IsStale.ShouldBeFalse();

        store.FailReads = true;
        time.Advance(Poll + TimeSpan.FromMilliseconds(1));
        var stale = await provider.GetAsync();

        stale.IsStale.ShouldBeTrue();
        stale.Snapshot!.ByTableKey.ShouldContainKey("acme.sales.orders");

        store.FailReads = false;
        (await provider.GetAsync()).IsStale.ShouldBeTrue("the retry waits for its interval, it does not hammer the store");
        time.Advance(DataContractSnapshotProvider.RetryInterval + TimeSpan.FromMilliseconds(1));

        var recovered = await provider.GetAsync();
        recovered.IsStale.ShouldBeFalse();
        recovered.Failure.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Without_any_snapshot_the_failure_is_reported_and_rethrown_with_its_type()
    {
        var (store, _, provider) = Create();
        store.FailReads = true;

        var view = await provider.GetAsync();

        view.Snapshot.ShouldBeNull();
        view.Failure.ShouldBeOfType<InvalidOperationException>();
        Should.Throw<InvalidOperationException>(() => view.RequireSnapshot());
    }

    [Fact]
    public async Task Invalidate_makes_the_next_read_compare_the_generation()
    {
        var (store, _, provider) = Create();
        await provider.GetAsync();
        var reads = store.GenerationReads;

        provider.Invalidate();
        await provider.GetAsync();

        store.GenerationReads.ShouldBe(reads + 1);
    }

    [Fact]
    public async Task Concurrent_readers_share_one_load()
    {
        var (store, _, provider) = Create();
        await store.UpsertAsync(Contract(), null);

        var views = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => provider.GetAsync().AsTask()));

        views.ShouldAllBe(v => v.Snapshot != null);
        store.FullLoads.ShouldBe(1);
    }
}
