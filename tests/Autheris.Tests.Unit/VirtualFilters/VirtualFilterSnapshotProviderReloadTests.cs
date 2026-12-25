using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.VirtualFilters;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.VirtualFilters;

[Trait("Category", "Security")]
public sealed class VirtualFilterSnapshotProviderReloadTests
{
    [Fact]
    public async Task A_failed_reload_keeps_the_invalidation_pending()
    {
        var repo = new FlakyRepository();
        using var provider = new VirtualFilterSnapshotProvider(repo, InertDependency.Of<IContainerOwnership>());
        (await provider.GetAsync()).Generation.ShouldBe(1);

        provider.Invalidate();
        repo.FailGeneration = true;
        await Should.ThrowAsync<InvalidOperationException>(async () => await provider.GetAsync());

        repo.FailGeneration = false;
        repo.Generation = 2;
        (await provider.GetAsync()).Generation.ShouldBe(2);
    }

    private sealed class FlakyRepository : IVirtualFilterRepository
    {
        public long Generation { get; set; } = 1;
        public bool FailGeneration { get; set; }

        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(new VirtualFilterSnapshot(Generation, [], []));

        public Task<long> GetGenerationAsync(CancellationToken ct = default) =>
            FailGeneration ? throw new InvalidOperationException("database unavailable") : Task.FromResult(Generation);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) => Task.CompletedTask;
    }
}
