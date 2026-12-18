namespace Autheris.Tests.Unit.Governance.Retention;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Retention;
using Autheris.Application.State;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class GovernanceRetentionHostedServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
    private const int Batch = GovernanceRetentionHostedService.BatchSize;

    private sealed class FakeStore : IGovernanceRetentionStore
    {
        public Queue<int> CatalogResults { get; } = new();
        public Queue<int> ProposalResults { get; } = new();
        public List<(DateTimeOffset Cutoff, int Batch)> CatalogCalls { get; } = [];
        public List<(DateTimeOffset Cutoff, int Batch)> ProposalCalls { get; } = [];
        public Exception? CatalogFailure { get; set; }
        public Exception? ConsentFailure { get; set; }
        public Queue<int> ConsentResults { get; } = new();
        public Queue<int> RequestResults { get; } = new();
        public List<string> Order { get; } = [];
        public List<(DateTimeOffset Cutoff, int Batch)> ConsentCalls { get; } = [];
        public List<(DateTimeOffset Cutoff, int Batch)> RequestCalls { get; } = [];

        public Task<int> PurgeCatalogChangesAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            CatalogCalls.Add((cutoff, batchSize));
            if (CatalogFailure is not null)
            {
                throw CatalogFailure;
            }

            return Task.FromResult(CatalogResults.Count > 0 ? CatalogResults.Dequeue() : 0);
        }

        public Task<int> PurgeManifestProposalsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            ProposalCalls.Add((cutoff, batchSize));
            return Task.FromResult(ProposalResults.Count > 0 ? ProposalResults.Dequeue() : 0);
        }

        public Task<int> PurgeTerminalConsentsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            Order.Add("consents");
            ConsentCalls.Add((cutoff, batchSize));
            if (ConsentFailure is not null)
            {
                throw ConsentFailure;
            }

            return Task.FromResult(ConsentResults.Count > 0 ? ConsentResults.Dequeue() : 0);
        }

        public Task<int> PurgeTerminalConsentRequestsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            Order.Add("requests");
            RequestCalls.Add((cutoff, batchSize));
            return Task.FromResult(RequestResults.Count > 0 ? RequestResults.Dequeue() : 0);
        }
    }

    private static GovernanceRetentionHostedService Create(FakeStore? store) => new(store, new FakeTimeProvider(Now));

    [Fact]
    public async Task Cycle_PurgesBothTables_WithTheRetentionCutoffs_UntilABatchComesBackShort()
    {
        var store = new FakeStore();
        store.CatalogResults.Enqueue(Batch);
        store.CatalogResults.Enqueue(Batch);
        store.CatalogResults.Enqueue(12);
        store.ProposalResults.Enqueue(3);

        var (catalog, proposals, _, _) = await Create(store).RunCycleAsync(CancellationToken.None);

        catalog.ShouldBe((2 * Batch) + 12);
        proposals.ShouldBe(3);
        store.CatalogCalls.Count.ShouldBe(3);
        store.CatalogCalls.ShouldAllBe(c => c.Cutoff == Now.AddDays(-GovernanceRetentionHostedService.CatalogChangesRetentionDays) && c.Batch == Batch);
        store.ProposalCalls.ShouldHaveSingleItem().ShouldBe((Now.AddDays(-GovernanceRetentionHostedService.ManifestProposalRetentionDays), Batch));
    }

    [Fact]
    public async Task Cycle_IsBoundedPerTable()
    {
        var store = new FakeStore();
        for (var i = 0; i < GovernanceRetentionHostedService.MaxBatchesPerCycle + 10; i++)
        {
            store.CatalogResults.Enqueue(Batch);
        }

        await Create(store).RunCycleAsync(CancellationToken.None);

        store.CatalogCalls.Count.ShouldBe(GovernanceRetentionHostedService.MaxBatchesPerCycle);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PurgeFailure_IsIsolated_AndDoesNotThrow()
    {
        var store = new FakeStore { CatalogFailure = new InvalidOperationException("db down") };
        store.ProposalResults.Enqueue(4);

        var (catalog, proposals, _, _) = await Create(store).RunCycleAsync(CancellationToken.None);

        catalog.ShouldBe(0);
        proposals.ShouldBe(4, "a failing table never stops the other one");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Consent_purge_uses_the_terminal_horizon_and_runs_before_requests()
    {
        var store = new FakeStore();
        store.ConsentResults.Enqueue(Batch);
        store.ConsentResults.Enqueue(7);
        store.RequestResults.Enqueue(2);

        var (_, _, consents, requests) = await Create(store).RunCycleAsync(CancellationToken.None);

        consents.ShouldBe(Batch + 7);
        requests.ShouldBe(2);
        store.Order.ShouldBe(["consents", "consents", "requests"]);
        var cutoff = Now.AddDays(-GovernanceRetentionHostedService.TerminalConsentRetentionDays);
        store.ConsentCalls.ShouldAllBe(c => c.Cutoff == cutoff && c.Batch == Batch);
        store.RequestCalls.ShouldHaveSingleItem().ShouldBe((cutoff, Batch));
        GovernanceRetentionHostedService.TerminalConsentRetentionDays.ShouldBe(400);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Consent_purge_failure_does_not_stop_the_request_purge()
    {
        var store = new FakeStore { ConsentFailure = new InvalidOperationException("db down") };
        store.RequestResults.Enqueue(1);

        var (_, _, consents, requests) = await Create(store).RunCycleAsync(CancellationToken.None);

        consents.ShouldBe(0);
        requests.ShouldBe(1);
    }

    [Fact]
    public async Task WithoutSqlStore_TheServiceIsIdle()
    {
        (await Create(null).RunCycleAsync(CancellationToken.None)).ShouldBe((0, 0, 0, 0));
        GovernanceRetentionHostedService.CatalogChangesRetentionDays.ShouldBe(90);
        GovernanceRetentionHostedService.ManifestProposalRetentionDays.ShouldBe(90);
    }

    [Fact]
    public async Task RunCycleWithLeaseAsync_WhenLeaseAcquired_RunsPurgeAndDisposesLease()
    {
        var store = new FakeStore();
        store.CatalogResults.Enqueue(5);
        var lease = new FakeLease();
        var cluster = new StubClusterStateProvider
        {
            OnTryAcquireLease = (key, _, _) =>
            {
                key.ShouldBe(GovernanceRetentionHostedService.PurgeLeaseKey);
                return new ValueTask<IDistributedLease?>(lease);
            }
        };

        var service = new GovernanceRetentionHostedService(store, new FakeTimeProvider(Now), logger: null, cluster);
        var result = await service.RunCycleWithLeaseAsync(CancellationToken.None);

        result.ShouldBe((5, 0, 0, 0));
        lease.Disposed.ShouldBeTrue();
    }

    [Fact]
    public async Task RunCycleWithLeaseAsync_WhenLeaseBusy_SkipsPurgeAndReturnsNull()
    {
        var store = new FakeStore();
        store.CatalogResults.Enqueue(5);
        var cluster = new StubClusterStateProvider
        {
            OnTryAcquireLease = (_, _, _) => new ValueTask<IDistributedLease?>((IDistributedLease?)null)
        };

        var service = new GovernanceRetentionHostedService(store, new FakeTimeProvider(Now), logger: null, cluster);
        var result = await service.RunCycleWithLeaseAsync(CancellationToken.None);

        result.ShouldBeNull();
        store.CatalogCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task RunCycleWithLeaseAsync_WhenStoreUnavailable_DefersPurgeAndReturnsNull()
    {
        var store = new FakeStore();
        store.CatalogResults.Enqueue(5);
        var cluster = new StubClusterStateProvider
        {
            OnTryAcquireLease = (key, _, _) => throw new ClusterStateUnavailableException("lease", key, null)
        };

        var service = new GovernanceRetentionHostedService(store, new FakeTimeProvider(Now), logger: null, cluster);
        var result = await service.RunCycleWithLeaseAsync(CancellationToken.None);

        result.ShouldBeNull();
        store.CatalogCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task RunCycleWithLeaseAsync_WhenLeaseLost_CancelsInFlightPurgeAndReturnsNull()
    {
        var lease = new FakeLease();
        var store = new CancellingStore(lease);
        var cluster = new StubClusterStateProvider
        {
            OnTryAcquireLease = (_, _, _) => new ValueTask<IDistributedLease?>(lease)
        };

        var service = new GovernanceRetentionHostedService(store, new FakeTimeProvider(Now), logger: null, cluster);
        var result = await service.RunCycleWithLeaseAsync(CancellationToken.None);

        result.ShouldBeNull();
        lease.Disposed.ShouldBeTrue();
        store.RequestCallsCount.ShouldBe(0);
    }

    [Fact]
    public async Task RunCycleWithLeaseAsync_WithoutClusterState_RunsPurgeDirectly()
    {
        var store = new FakeStore();
        store.CatalogResults.Enqueue(3);

        var service = new GovernanceRetentionHostedService(store, new FakeTimeProvider(Now));
        var result = await service.RunCycleWithLeaseAsync(CancellationToken.None);

        result.ShouldBe((3, 0, 0, 0));
    }

    private sealed class FakeLease : IDistributedLease
    {
        private readonly CancellationTokenSource _lost = new();
        public bool Disposed { get; private set; }
        public string ResourceKey => GovernanceRetentionHostedService.PurgeLeaseKey;
        public long Token => 1;
        public CancellationToken LeaseLost => _lost.Token;
        public DateTimeOffset LastConfirmedAt => Now;
        public void Lose() => _lost.Cancel();
        public ValueTask DisposeAsync()
        {
            Disposed = true;
            _lost.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class CancellingStore(FakeLease lease) : IGovernanceRetentionStore
    {
        public int RequestCallsCount { get; private set; }

        public Task<int> PurgeCatalogChangesAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            lease.Lose();
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(0);
        }

        public Task<int> PurgeManifestProposalsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
            => Task.FromResult(0);

        public Task<int> PurgeTerminalConsentsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
            => Task.FromResult(0);

        public Task<int> PurgeTerminalConsentRequestsAsync(DateTimeOffset cutoff, int batchSize, CancellationToken ct = default)
        {
            RequestCallsCount++;
            return Task.FromResult(0);
        }
    }
}
