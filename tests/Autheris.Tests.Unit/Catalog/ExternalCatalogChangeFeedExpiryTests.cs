namespace Autheris.Tests.Unit.Catalog;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Security;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Xunit;

/// <summary>
/// Issue #1817: the catalog change feed decides cursor expiry from the page it reads (no separate MIN(seq) read a purge can overtake), and it
/// answers 410 only together with a change the caller may see, so a free sinceSeq cannot probe the tenant's retained floor (in a quiet tenant
/// its head, the number of all changes, hidden ones included).
/// </summary>
public sealed class ExternalCatalogChangeFeedExpiryTests
{
    private static System.Security.Claims.ClaimsPrincipal App() =>
        ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);

    private static ExternalCatalogTestHarness NewHarness()
    {
        var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        return harness;
    }

    private static async Task IndexAsync(ExternalCatalogTestHarness harness) => await harness.CreateIndexer().IndexOnceAsync();

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangesFeed_PurgeGapFollowedOnlyByHiddenChanges_IsNoExpiryOracle()
    {
        await using var harness = NewHarness();
        harness.AddTable("pg", "ledger_a", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 1, visible
        harness.AddTable("pg", "secret_x", ownerTenantId: "tenant-a", hidden: true);
        await IndexAsync(harness); // seq 2, hidden
        harness.AddTable("pg", "secret_y", ownerTenantId: "tenant-a", hidden: true);
        await IndexAsync(harness); // seq 3, hidden head
        harness.ChangeStore.PurgeBelow("tenant-a", 3);

        // Every probe below, at and beyond the hidden head answers the same: 200, no item, the caller's own checkpoint, no cursor.
        foreach (var since in new long[] { 1, 2, 3, 4, 1000 })
        {
            var response = await harness.GetChangesAsync(App(), since: since);
            response.StatusCode.Should().Be(StatusCodes.Status200OK, $"sinceSeq={since} must not reveal the retained floor");
            var body = response.ReadJson();
            body.GetProperty("items").GetArrayLength().Should().Be(0);
            body.GetProperty("nextSinceSeq").GetInt64().Should().Be(since);
            if (body.TryGetProperty("nextCursor", out var cursor))
            {
                cursor.ValueKind.Should().Be(System.Text.Json.JsonValueKind.Null);
            }
            response.Body.Should().NotContain("secret_");
        }

        // A change the caller may see after the gap: the purged range can no longer be replayed, so the old checkpoint expires.
        harness.AddTable("pg", "ledger_b", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 4, visible
        var expired = await harness.GetChangesAsync(App(), since: 1);
        expired.StatusCode.Should().Be(StatusCodes.Status410Gone);
        expired.Body.Should().Contain("CURSOR_EXPIRED");
        expired.Body.Should().NotContain("ledger_");
        expired.Body.Should().NotContain("secret_");

        var current = await harness.GetChangesAsync(App(), since: 2);
        current.StatusCode.Should().Be(StatusCodes.Status200OK);
        current.ReadJson().GetProperty("items").EnumerateArray().Select(i => i.GetProperty("objectId").GetString()).Should().ContainSingle()
            .Which!.EndsWith("ledger_b", System.StringComparison.Ordinal).Should().BeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangesFeed_PurgeCommittingBeforeThePageRead_IsExpired_NeverASilentSkip()
    {
        await using var harness = NewHarness();
        harness.AddTable("pg", "ledger_a", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 1
        harness.AddTable("pg", "ledger_b", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 2
        harness.AddTable("pg", "ledger_c", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 3

        // The client sits exactly at the retained boundary; the purge of seq 2 commits right before the page is read.
        harness.ChangeStore.BeforeRead = () => harness.ChangeStore.PurgeBelow("tenant-a", 3);
        var response = await harness.GetChangesAsync(App(), since: 1);

        response.StatusCode.Should().Be(StatusCodes.Status410Gone, "a page that starts after a purge gap must never advance the checkpoint past ledger_b");
        response.Body.Should().Contain("CURSOR_EXPIRED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangesFeed_PurgeGapBeforeHiddenWindows_TravelsInTheSealedCursor_AndExpiresWithTheFirstVisibleChange()
    {
        await using var harness = NewHarness();
        harness.AddTable("pg", "ledger_a", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 1
        for (var i = 0; i < 25; i++)
        {
            harness.AddTable("pg", $"secret_{i:D2}", ownerTenantId: "tenant-a", hidden: true);
        }

        await IndexAsync(harness); // seq 2..26, hidden
        harness.AddTable("pg", "ledger_z", ownerTenantId: "tenant-a", hidden: false);
        await IndexAsync(harness); // seq 27, visible
        harness.ChangeStore.PurgeBelow("tenant-a", 5);

        // Behind the gap and without the gap the first page looks the same: hidden windows only, a sealed cursor of the same length.
        var gapFirst = await harness.GetChangesAsync(App(), since: 1, limit: 1);
        var plainFirst = await harness.GetChangesAsync(App(), since: 4, limit: 1);
        gapFirst.StatusCode.Should().Be(StatusCodes.Status200OK);
        plainFirst.StatusCode.Should().Be(StatusCodes.Status200OK);
        var gapCursor = gapFirst.ReadJson().GetProperty("nextCursor").GetString();
        var plainCursor = plainFirst.ReadJson().GetProperty("nextCursor").GetString();
        gapCursor.Should().NotBeNull();
        plainCursor.Should().NotBeNull();
        gapCursor!.Length.Should().Be(plainCursor!.Length);

        (await FollowAsync(harness, 1, gapCursor)).Should().Be(StatusCodes.Status410Gone);
        (await FollowAsync(harness, 4, plainCursor)).Should().Be(StatusCodes.Status200OK);
    }

    private static async Task<int> FollowAsync(ExternalCatalogTestHarness harness, long since, string? cursor)
    {
        for (var page = 0; page < 20; page++)
        {
            var response = await harness.GetChangesAsync(App(), since: since, limit: 1, cursor: cursor);
            if (response.StatusCode != StatusCodes.Status200OK)
            {
                return response.StatusCode;
            }

            var body = response.ReadJson();
            if (body.GetProperty("items").GetArrayLength() > 0)
            {
                return response.StatusCode;
            }

            cursor = body.TryGetProperty("nextCursor", out var next) ? next.GetString() : null;
            if (cursor is null)
            {
                return response.StatusCode;
            }
        }

        return 0;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Changes_SealedCursor_CarriesThePurgeGap_WithoutChangingItsLength()
    {
        var key = new byte[32];
        var now = ExternalCatalogTestHarness.FixedNow;
        var plain = CatalogChangesCursor.Seal(key, "tenant-a", "scope", 1, 40, 0, now);
        var gap = CatalogChangesCursor.Seal(key, "tenant-a", "scope", 1, 40, 0, now, purgeGap: true);

        gap.Length.Should().Be(plain.Length);
        CatalogChangesCursor.TryUnseal(key, "tenant-a", "scope", gap, now, out _, out _, out _, out var sealedGap).Should().BeTrue();
        sealedGap.Should().BeTrue();
        CatalogChangesCursor.TryUnseal(key, "tenant-a", "scope", plain, now, out _, out _, out _, out var noGap).Should().BeTrue();
        noGap.Should().BeFalse();
    }
}
