namespace Autheris.Tests.Unit.VirtualFilters;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class VirtualFilterSnapshotProviderTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task FailedCheckAfterInvalidation_IsRepeatedOnTheNextRequest()
    {
        var repository = new FlakyRepository();
        var options = Options.Create(new GatewayOptions { VirtualFilters = new VirtualFilterOptions { GenerationCheckSeconds = 3600 } });
        using var provider = new VirtualFilterSnapshotProvider(repository, InertDependency.Of<IContainerOwnership>(), options);
        await provider.GetAsync();

        provider.Invalidate();
        repository.FailNext = true;
        await Should.ThrowAsync<InvalidOperationException>(async () => await provider.GetAsync());
        var checksBefore = repository.GenerationChecks;
        await provider.GetAsync();

        repository.GenerationChecks.ShouldBe(checksBefore + 1);
    }

    private sealed class FlakyRepository : IVirtualFilterRepository
    {
        public bool FailNext { get; set; }

        public int GenerationChecks { get; private set; }

        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) => Task.FromResult(new VirtualFilterSnapshot(1, [], []));

        public Task<long> GetGenerationAsync(CancellationToken ct = default)
        {
            GenerationChecks++;
            if (FailNext)
            {
                FailNext = false;
                throw new InvalidOperationException("database unavailable");
            }

            return Task.FromResult(1L);
        }

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) => Task.CompletedTask;
    }
}
