using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.External;
using Autheris.Application.Governance.Retention;
using Autheris.Domain.Common;
using Autheris.Tests.Common;
using FluentAssertions;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>Issue #1789: retention of the catalog change feed keeps the newest change per tenant and expires cursors before the retained range.</summary>
public abstract partial class CatalogContract
{
    private static readonly DateTimeOffset LongAgo = new(2020, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset RetentionCutoff = new(2021, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static CatalogVersionUpsert Upsert(string objectId, bool removed = false) => new(objectId, new string(removed ? 'd' : 'c', 64), removed);

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ChangeFeed_Purge_keeps_the_newest_change_per_tenant()
    {
        if (!Store.IsAvailable) return;

        var changeStore = (ICatalogChangeStore)Store.PolicyEpochs;
        var retention = (IGovernanceRetentionStore)Store.PolicyEpochs;
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.a"), Upsert("src.dbo.b"), Upsert("src.dbo.gone", removed: true)], LongAgo);
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.c")], LongAgo.AddDays(1));
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.only")], LongAgo);

        while (await retention.PurgeCatalogChangesAsync(RetentionCutoff, 100) > 0)
        {
        }

        var feed = await changeStore.ReadCatalogChangesAsync(0, 100);
        feed.Changes.Select(c => c.Seq).Should().Equal(4L);
        (await changeStore.ReadCatalogChangesAsync(0, 100)).Changes.Should().ContainSingle().Which.Seq.Should().Be(1);

        // The tombstone of the purged removal is gone; live objects keep their version rows.
        var versions = await changeStore.GetObjectVersionsAsync();
        versions.Keys.Should().BeEquivalentTo(["src.dbo.a", "src.dbo.b", "src.dbo.c"]);

        // The sequence continues after the retained head; it never restarts.
        (await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.d")], LongAgo.AddDays(2))).Should().Be(5);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task ChangeFeed_cursor_below_retained_range_is_expired()
    {
        if (!Store.IsAvailable) return;

        var changeStore = (ICatalogChangeStore)Store.PolicyEpochs;
        var retention = (IGovernanceRetentionStore)Store.PolicyEpochs;
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.a"), Upsert("src.dbo.b"), Upsert("src.dbo.c")], LongAgo);
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.d")], DateTimeOffset.UtcNow);
        while (await retention.PurgeCatalogChangesAsync(RetentionCutoff, 100) > 0)
        {
        }

        // The expiry is decided from the page itself (one statement, no separate MIN read that a purge could overtake): the first retained
        // change lies more than one past the cursor. The page carries the retained rows; the reader decides what it discloses.
        var expired = await changeStore.ReadCatalogChangesAsync(1, 100);
        expired.CursorExpired.Should().BeTrue();
        expired.Changes.Select(c => c.Seq).Should().Equal(4L);

        (await changeStore.ReadCatalogChangesAsync(3, 100)).CursorExpired.Should().BeFalse();
        (await changeStore.ReadCatalogChangesAsync(0, 100)).Changes.Select(c => c.Seq).Should().Equal(4L);
        var beyond = await changeStore.ReadCatalogChangesAsync(99, 100);
        beyond.CursorExpired.Should().BeFalse("a cursor beyond the head never reveals anything");
        beyond.Changes.Should().BeEmpty();
        await changeStore.ApplyVersionChangesAsync([Upsert("src.dbo.x"), Upsert("src.dbo.y")], DateTimeOffset.UtcNow);
        (await changeStore.ReadCatalogChangesAsync(1, 100)).CursorExpired.Should().BeFalse();
    }
}
