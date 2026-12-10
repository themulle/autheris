namespace Autheris.Tests.Unit.Governance.Retention;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Retention;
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

        var (catalog, proposals) = await Create(store).RunCycleAsync(CancellationToken.None);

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

        var (catalog, proposals) = await Create(store).RunCycleAsync(CancellationToken.None);

        catalog.ShouldBe(0);
        proposals.ShouldBe(4, "a failing table never stops the other one");
    }

    [Fact]
    public async Task WithoutSqlStore_TheServiceIsIdle()
    {
        (await Create(null).RunCycleAsync(CancellationToken.None)).ShouldBe((0, 0));
        GovernanceRetentionHostedService.CatalogChangesRetentionDays.ShouldBe(90);
        GovernanceRetentionHostedService.ManifestProposalRetentionDays.ShouldBe(90);
    }
}
