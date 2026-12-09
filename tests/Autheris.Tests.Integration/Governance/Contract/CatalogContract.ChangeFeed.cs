using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Tests.Common;
using FluentAssertions;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Issue #1786: catalog change sequence allocation is serialised per tenant.</summary>
public abstract partial class CatalogContract
{
    /// <summary>
    /// Issue #1786: concurrent indexer runs for one tenant serialise their sequence allocation, so no batch fails on a duplicate
    /// sequence and every change gets its own number.
    /// </summary>
    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task CatalogChangeStore_concurrent_appends_allocate_distinct_sequences()
    {
        if (!Store.IsAvailable) return;

        var changeStore = (Autheris.Application.Catalog.External.ICatalogChangeStore)Store.PolicyEpochs;
        var now = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
        const int writers = 8;
        const int perWriter = 5;
        var batches = Enumerable.Range(0, writers)
            .Select(w => (IReadOnlyList<Autheris.Application.Catalog.External.CatalogVersionUpsert>)Enumerable.Range(0, perWriter)
                .Select(i => new Autheris.Application.Catalog.External.CatalogVersionUpsert($"catalog.dbo.conc_{w}_{i}_{Guid.NewGuid():N}", new string('c', 64), Removed: false))
                .ToList())
            .ToList();

        await Task.WhenAll(batches.Select(b => Task.Run(() => changeStore.ApplyVersionChangesAsync(TestTenants.Default, b, now))));

        var feed = await changeStore.ReadCatalogChangesAsync(TestTenants.Default, 0, 500);
        var seqs = feed.Changes.Where(c => c.ObjectId.StartsWith("catalog.dbo.conc_", StringComparison.Ordinal)).Select(c => c.Seq).ToList();
        seqs.Should().HaveCount(writers * perWriter);
        seqs.Distinct().Should().HaveCount(writers * perWriter);
    }
}
