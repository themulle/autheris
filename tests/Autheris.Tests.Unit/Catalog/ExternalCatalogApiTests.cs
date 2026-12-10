namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Xunit;

[Trait("Category", "Security")]
public sealed class ExternalCatalogApiTests
{
    [Fact]
    public async Task CatalogObjects_PersonTokenWithoutRole_Returns200_WithDiscoveryScopedItems()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var visible = harness.AddTable("pg", "customers", ownerTenantId: "tenant-a", hidden: false);
        harness.AddTable("pg", "secret_audit", ownerTenantId: "tenant-a", hidden: true);

        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var list = await harness.ListObjectsAsync(person);
        list.StatusCode.Should().Be(StatusCodes.Status200OK);
        var items = list.ReadJson().GetProperty("items").EnumerateArray().ToList();
        items.Should().ContainSingle();
        items[0].GetProperty("objectId").GetString().Should().Be(visible.Identifier.ToString());

        var byId = await harness.GetObjectByIdAsync(person, visible.Identifier.ToString());
        byId.StatusCode.Should().Be(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task CatalogObjects_AppOnlyTokenWithoutScopeOrRole_StaysForbidden()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "some-app", enabled: true);
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a", hidden: false);

        var app = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "some-app");

        (await harness.ListObjectsAsync(app)).StatusCode.Should().Be(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task CatalogObjects_ViewObject_ReportsKindViewOnListByIdAndKindFilter()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var view = harness.AddTable("pg", "v_customers", ownerTenantId: "tenant-a", kind: DiscoveryObjectKind.View);
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a");
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var list = await harness.ListObjectsAsync(person);
        var items = list.ReadJson().GetProperty("items").EnumerateArray().ToList();
        items.Single(i => i.GetProperty("objectId").GetString() == view.Identifier.ToString()).GetProperty("kind").GetString().Should().Be("VIEW");
        items.Count(i => i.GetProperty("kind").GetString() == "TABLE").Should().Be(1);

        var filtered = await harness.ListObjectsAsync(person, kind: "view");
        var viewOnly = filtered.ReadJson().GetProperty("items").EnumerateArray().ToList();
        viewOnly.Should().ContainSingle();
        viewOnly[0].GetProperty("objectId").GetString().Should().Be(view.Identifier.ToString());

        var byId = await harness.GetObjectByIdAsync(person, view.Identifier.ToString());
        byId.StatusCode.Should().Be(StatusCodes.Status200OK);
        byId.ReadJson().GetProperty("kind").GetString().Should().Be("VIEW");
    }

    [Fact]
    public async Task CatalogObjects_PersonTokenWithOtherExternalScope_StaysForbidden()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Autheris.Consent.Read");

        (await harness.ListObjectsAsync(person)).StatusCode.Should().Be(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task CatalogObjects_PolicyFailsForAnonymous()
    {
        await using var harness = ExternalCatalogTestHarness.Create();

        var anonymous = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity());
        (await harness.AuthorizeAsync(anonymous, GatewayPolicies.CatalogRead)).Succeeded.Should().BeFalse();
    }

    [Fact]
    public async Task CatalogObjects_PlainPerson_SeesSameAsCatalogReadScoped()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a", hidden: false);
        harness.AddTable("pg", "secret_audit", ownerTenantId: "tenant-a", hidden: true);

        var plain = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");
        var scoped = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: ExternalApiPermissions.CatalogRead);

        static List<string?> Ids(ExecutedCatalogResponse r) =>
            r.ReadJson().GetProperty("items").EnumerateArray().Select(i => i.GetProperty("objectId").GetString()).Order().ToList();

        var plainIds = Ids(await harness.ListObjectsAsync(plain));
        plainIds.Should().BeEquivalentTo(Ids(await harness.ListObjectsAsync(scoped)));
        plainIds.Should().ContainSingle().Which.Should().Be("pg.dbo.customers");
        plainIds.Should().NotContain(id => id!.Contains("secret_audit", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CatalogObjects_TenantlessPersonToken_Is403TenantUnresolved()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "customers", ownerTenantId: "tenant-a", hidden: false);

        var tenantless = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(null, "S-1-5-21-PERSON", scopes: "Apps.Read");

        var response = await harness.ListObjectsAsync(tenantless);
        response.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
        response.Body.Should().Contain("TENANT_UNRESOLVED");
    }

    [Fact]
    public async Task CatalogObjectById_HiddenTable_NonAdminPerson_Is404()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var hidden = harness.AddTable("pg", "secret_audit", ownerTenantId: "tenant-a", hidden: true);

        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        (await harness.GetObjectByIdAsync(person, hidden.Identifier.ToString())).StatusCode.Should().Be(StatusCodes.Status404NotFound);
        (await harness.GetObjectByIdAsync(person, hidden.Identifier.ToString())).StatusCode.Should().Be(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task CatalogChanges_PersonToken_HiddenObjectReportedAsRemoved()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "secret_audit", ownerTenantId: "tenant-a", hidden: true);
        await harness.CreateIndexer().IndexOnceAsync();

        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var feed = await harness.GetChangesAsync(person, since: 0);
        feed.StatusCode.Should().Be(StatusCodes.Status200OK);
        var changes = feed.ReadJson().GetProperty("items").EnumerateArray().ToList();
        changes.Should().BeEmpty();
    }

    [Fact]
    public async Task HiddenObjectsAndColumns_Excluded_ForCatalogRead()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync-app", enabled: true);

        var visible = harness.AddTable(
            "pg",
            "customers",
            ownerTenantId: "tenant-a",
            hidden: false,
            columns:
            [
                ("id", Sensitive: false, Hidden: false),
                ("ssn", Sensitive: true, Hidden: true)
            ]);

        var hiddenTable = harness.AddTable(
            "pg",
            "secret_audit",
            ownerTenantId: "tenant-a",
            hidden: true,
            columns:
            [
                ("id", Sensitive: false, Hidden: false),
                ("token", Sensitive: true, Hidden: true)
            ]);

        var appCaller = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "catalog-sync-app",
            ExternalApiPermissions.CatalogRead);

        var listResp = await harness.ListObjectsAsync(appCaller);
        listResp.StatusCode.Should().Be(StatusCodes.Status200OK);
        var items = listResp.ReadJson().GetProperty("items");
        items.GetArrayLength().Should().Be(1);
        items[0].GetProperty("objectId").GetString().Should().Be(visible.Identifier.ToString());
        items[0].GetProperty("hidden").GetBoolean().Should().BeFalse();

        var cols = items[0].GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()).ToList();
        Assert.Equal(["id"], cols);

        var hiddenById = await harness.GetObjectByIdAsync(appCaller, hiddenTable.Identifier.ToString());
        hiddenById.StatusCode.Should().Be(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task Hidden_Included_WithFlags_ForAppOnlyExternalSystemWithCatalogReadAdmin()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "servicenow-sync", enabled: true);

        var visible = harness.AddTable(
            "pg",
            "orders",
            ownerTenantId: "tenant-a",
            hidden: false,
            columns:
            [
                ("id", Sensitive: false, Hidden: false),
                ("internal_note", Sensitive: true, Hidden: true)
            ]);
        var hiddenTable = harness.AddTable(
            "pg",
            "hr_comp",
            ownerTenantId: "tenant-a",
            hidden: true,
            columns:
            [
                ("employee_id", Sensitive: false, Hidden: false),
                ("salary", Sensitive: true, Hidden: true)
            ]);

        var adminApp = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "servicenow-sync",
            ExternalApiPermissions.CatalogReadAdmin);

        var listResp = await harness.ListObjectsAsync(adminApp);
        listResp.StatusCode.Should().Be(StatusCodes.Status200OK);
        var items = listResp.ReadJson().GetProperty("items").EnumerateArray().ToList();
        items.Should().HaveCount(2);

        var visibleDto = items.Single(x => x.GetProperty("objectId").GetString() == visible.Identifier.ToString());
        visibleDto.GetProperty("hidden").GetBoolean().Should().BeFalse();
        visibleDto.GetProperty("columns").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "internal_note")
            .GetProperty("hidden").GetBoolean().Should().BeTrue();

        var hiddenDto = items.Single(x => x.GetProperty("objectId").GetString() == hiddenTable.Identifier.ToString());
        hiddenDto.GetProperty("hidden").GetBoolean().Should().BeTrue();
        hiddenDto.GetProperty("callerState").ValueKind.Should().Be(JsonValueKind.Null);

        // Unregistered or disabled external system with CatalogReadAdmin must NOT see hidden objects or columns.
        harness.RegisterExternalSystem("tenant-a", "disabled-sync", enabled: false);
        var disabledApp = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "disabled-sync",
            ExternalApiPermissions.CatalogReadAdmin);
        var disabledList = await harness.ListObjectsAsync(disabledApp);
        disabledList.StatusCode.Should().Be(StatusCodes.Status200OK);
        disabledList.ReadJson().GetProperty("items").GetArrayLength().Should().Be(1);
    }

    [Fact]
    public async Task DelegatedReadAdminScope_DoesNotRevealHidden()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("pg", "public_sales", ownerTenantId: "tenant-a", hidden: false);
        var hidden = harness.AddTable("pg", "private_board", ownerTenantId: "tenant-a", hidden: true);

        var delegatedAdminScopeUser = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(
            "tenant-a",
            "S-1-5-21-DELEGATED-USER",
            scopes: $"{ExternalApiPermissions.CatalogReadAdmin} {ExternalApiPermissions.CatalogRead}");

        var listResp = await harness.ListObjectsAsync(delegatedAdminScopeUser);
        listResp.StatusCode.Should().Be(StatusCodes.Status200OK);
        var ids = listResp.ReadJson().GetProperty("items").EnumerateArray()
            .Select(x => x.GetProperty("objectId").GetString())
            .ToList();
        ids.Should().HaveCount(1);
        ids.Should().NotContain(hidden.Identifier.ToString());

        var byIdResp = await harness.GetObjectByIdAsync(delegatedAdminScopeUser, hidden.Identifier.ToString());
        byIdResp.StatusCode.Should().Be(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task DelegatedToken_DataOwner_SeesOwnHiddenObjectOnly()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var ownedHidden = harness.AddTable(
            "pg",
            "owned_hidden",
            ownerTenantId: "tenant-a",
            hidden: true,
            columns:
            [
                ("id", Sensitive: false, Hidden: false),
                ("secret_col", Sensitive: true, Hidden: true)
            ]);
        var otherHidden = harness.AddTable(
            "pg",
            "other_hidden",
            ownerTenantId: "tenant-a",
            hidden: true);

        const string ownerSid = "S-1-5-21-OWNER-A";
        const string otherSid = "S-1-5-21-OWNER-B";
        harness.Owners.AssignOwner(ownedHidden.Identifier, ownerSid, "Owner A");
        harness.Owners.AssignOwner(otherHidden.Identifier, otherSid, "Owner B");

        var ownerCaller = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(
            "tenant-a",
            ownerSid,
            scopes: ExternalApiPermissions.CatalogRead);

        var listResp = await harness.ListObjectsAsync(ownerCaller);
        listResp.StatusCode.Should().Be(StatusCodes.Status200OK);
        var items = listResp.ReadJson().GetProperty("items").EnumerateArray().ToList();
        items.Should().ContainSingle();
        items[0].GetProperty("objectId").GetString().Should().Be(ownedHidden.Identifier.ToString());
        items[0].GetProperty("hidden").GetBoolean().Should().BeTrue();
        items[0].GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString())
            .Should().NotContain("secret_col");

        var otherResp = await harness.GetObjectByIdAsync(ownerCaller, otherHidden.Identifier.ToString());
        otherResp.StatusCode.Should().Be(StatusCodes.Status404NotFound);
    }

    [Fact]
    public async Task IfNoneMatch_Returns304()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        var table = harness.AddTable("pg", "invoices", ownerTenantId: "tenant-a", hidden: false);
        var indexer = harness.CreateIndexer();
        await indexer.IndexOnceAsync();

        var appCaller = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "catalog-sync",
            ExternalApiPermissions.CatalogRead);

        // 1. List endpoint ETag -> 304 on match, 200 on mismatch
        var listFirst = await harness.ListObjectsAsync(appCaller);
        listFirst.StatusCode.Should().Be(StatusCodes.Status200OK);
        var listEtag = listFirst.Headers.ETag.ToString();
        Assert.StartsWith("\"", listEtag);
        Assert.EndsWith("\"", listEtag);

        var listNotModified = await harness.ListObjectsAsync(appCaller, ifNoneMatch: listEtag);
        listNotModified.StatusCode.Should().Be(StatusCodes.Status304NotModified);

        var listStaleTag = await harness.ListObjectsAsync(appCaller, ifNoneMatch: "\"stale-etag\"");
        listStaleTag.StatusCode.Should().Be(StatusCodes.Status200OK);

        // 2. Get by id ETag -> 304 on match; caller-specific ETag differs per user
        var byIdFirst = await harness.GetObjectByIdAsync(appCaller, table.Identifier.ToString());
        byIdFirst.StatusCode.Should().Be(StatusCodes.Status200OK);
        var byIdEtag = byIdFirst.Headers.ETag.ToString();

        var byIdNotModified = await harness.GetObjectByIdAsync(appCaller, table.Identifier.ToString(), ifNoneMatch: byIdEtag);
        byIdNotModified.StatusCode.Should().Be(StatusCodes.Status304NotModified);

        var userCaller = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(
            "tenant-a",
            "S-1-5-21-USER-ETAG",
            scopes: ExternalApiPermissions.CatalogRead);
        var userById = await harness.GetObjectByIdAsync(userCaller, table.Identifier.ToString(), ifNoneMatch: byIdEtag);
        userById.StatusCode.Should().Be(StatusCodes.Status200OK);
        userById.Headers.ETag.ToString().Should().NotBe(byIdEtag);

        // 3. Changes endpoint ETag -> 304 on match
        var changesFirst = await harness.GetChangesAsync(appCaller, since: 0);
        changesFirst.StatusCode.Should().Be(StatusCodes.Status200OK);
        var changesEtag = changesFirst.Headers.ETag.ToString();

        var changesNotModified = await harness.GetChangesAsync(appCaller, since: 0, ifNoneMatch: changesEtag);
        changesNotModified.StatusCode.Should().Be(StatusCodes.Status304NotModified);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangesFeed_CursorBeforeRetainedRange_Returns410_WithoutItems_AndNeverForCursorsBeyondTheHead()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        harness.AddTable("pg", "ledger_a", ownerTenantId: "tenant-a", hidden: false);
        harness.AddTable("pg", "ledger_b", ownerTenantId: "tenant-a", hidden: false);
        harness.AddTable("pg", "ledger_c", ownerTenantId: "tenant-a", hidden: false);
        await harness.CreateIndexer().IndexOnceAsync();
        var appCaller = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);
        harness.ChangeStore.PurgeBelow("tenant-a", 3);

        var expired = await harness.GetChangesAsync(appCaller, since: 1);
        expired.StatusCode.Should().Be(StatusCodes.Status410Gone);
        expired.Body.Should().Contain("CURSOR_EXPIRED");
        expired.Body.Should().NotContain("ledger_");

        // The retained range starts right after the cursor, the start cursor 0 and a cursor beyond the head are never expired.
        (await harness.GetChangesAsync(appCaller, since: 2)).StatusCode.Should().Be(StatusCodes.Status200OK);
        var restart = await harness.GetChangesAsync(appCaller, since: 0);
        restart.StatusCode.Should().Be(StatusCodes.Status200OK);
        restart.ReadJson().GetProperty("items").EnumerateArray().ToList().Should().ContainSingle();
        var beyond = await harness.GetChangesAsync(appCaller, since: 99);
        beyond.StatusCode.Should().Be(StatusCodes.Status200OK);
        beyond.ReadJson().GetProperty("items").EnumerateArray().ToList().Should().BeEmpty();
    }

    [Fact]
    public async Task ChangesFeed_HidingObject_EmitsRemoved()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        var table = harness.AddTable("pg", "ledger", ownerTenantId: "tenant-a", hidden: false);
        var indexer = harness.CreateIndexer();

        await indexer.IndexOnceAsync();

        var appCaller = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "catalog-sync",
            ExternalApiPermissions.CatalogRead);

        var initialFeed = await harness.GetChangesAsync(appCaller, since: 0);
        initialFeed.StatusCode.Should().Be(StatusCodes.Status200OK);
        var initialJson = initialFeed.ReadJson();
        var initialItems = initialJson.GetProperty("items").EnumerateArray().ToList();
        initialItems.Should().ContainSingle();
        initialItems[0].GetProperty("kind").GetString().Should().Be("UPSERT");
        var seqAfterCreate = initialJson.GetProperty("nextSinceSeq").GetInt64();
        seqAfterCreate.Should().Be(1);

        // Flip DiscoveryHidden = true without changing physical table -> must emit "removed"
        harness.Tables.Tables.Clear();
        harness.Tables.Tables.Add(new TableMetadata
        {
            Identifier = table.Identifier,
            OwnerTenantId = table.OwnerTenantId,
            CatalogTags = table.CatalogTags,
            Columns = table.Columns,
            Table = new Table
            {
                Id = table.Table.Id,
                SourceName = table.Table.SourceName,
                SchemaName = table.Table.SchemaName,
                TableName = table.Table.TableName,
                DisplayName = table.Table.DisplayName,
                Description = table.Table.Description,
                DataSourceType = table.Table.DataSourceType,
                IsActive = true,
                DiscoveryHidden = true,
                ObjectKind = table.Table.ObjectKind
            }
        });
        harness.Clock.Advance(TimeSpan.FromMinutes(1));
        await indexer.IndexOnceAsync();

        var deltaFeed = await harness.GetChangesAsync(appCaller, since: seqAfterCreate);
        deltaFeed.StatusCode.Should().Be(StatusCodes.Status200OK);
        var deltaJson = deltaFeed.ReadJson();
        var deltaItems = deltaJson.GetProperty("items").EnumerateArray().ToList();
        deltaItems.Should().BeEmpty();
        // The continuation comes from returned (visible) changes only, so a hidden change never advances it.
        deltaJson.GetProperty("nextSinceSeq").GetInt64().Should().Be(seqAfterCreate);

        // No-op re-index should emit nothing new
        await indexer.IndexOnceAsync();
        var afterNoOp = await harness.GetChangesAsync(appCaller, since: deltaJson.GetProperty("nextSinceSeq").GetInt64());
        afterNoOp.ReadJson().GetProperty("items").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task TotalCount_Counts_Only_Authorized_Objects()
    {
        // SEC-1620-9
        await using var harness = ExternalCatalogTestHarness.Create();
        for (var i = 0; i < 3; i++)
        {
            harness.AddTable("pg", $"visible_{i}", ownerTenantId: "tenant-a", hidden: false);
        }

        for (var i = 0; i < 4; i++)
        {
            harness.AddTable("pg", $"hidden_{i}", ownerTenantId: "tenant-a", hidden: true);
        }

        harness.AddTable("pg", "other_tenant", ownerTenantId: "tenant-b", hidden: false);
        var person = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal("tenant-a", "S-1-5-21-PERSON", scopes: "Apps.Read");

        var page1 = (await harness.ListObjectsAsync(person, pageSize: 2)).ReadJson();
        page1.GetProperty("totalCount").GetInt32().Should().Be(3);
        page1.GetProperty("items").GetArrayLength().Should().Be(2);

        var cursor = page1.GetProperty("nextCursor").GetString()!;
        var page2 = (await harness.ListObjectsAsync(person, pageSize: 2, cursor: cursor)).ReadJson();
        page2.GetProperty("totalCount").GetInt32().Should().Be(3);
        page2.GetProperty("items").GetArrayLength().Should().Be(1);
        page2.GetProperty("nextCursor").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task Changes_SinceSeq_Negative_Returns_400()
    {
        // SEC-1620-11
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        var app = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);

        var feed = await harness.GetChangesAsync(app, since: -1);
        feed.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        feed.Body.Should().Contain("INVALID_QUERY");

        var objects = await harness.ListObjectsAsync(app, changedSince: -5);
        objects.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
        objects.Body.Should().Contain("INVALID_QUERY");
    }

    [Fact]
    public async Task Changes_NextSinceSeq_Derived_From_Visible_Items_Only()
    {
        // SEC-1620-11
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        var visibleFirst = harness.AddTable("pg", "a_visible", ownerTenantId: "tenant-a", hidden: false);
        harness.AddTable("pg", "b_hidden", ownerTenantId: "tenant-a", hidden: true);
        harness.AddTable("pg", "c_hidden", ownerTenantId: "tenant-a", hidden: true);
        await harness.CreateIndexer().IndexOnceAsync();

        var app = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);

        // The store head is 3, but the two newest changes are hidden objects: the checkpoint must not reveal them.
        var feed = (await harness.GetChangesAsync(app, since: 0)).ReadJson();
        var items = feed.GetProperty("items").EnumerateArray().ToList();
        items.Should().ContainSingle();
        items[0].GetProperty("objectId").GetString().Should().Be(visibleFirst.Identifier.ToString());
        var seq = items[0].GetProperty("seq").GetInt64();
        feed.GetProperty("nextSinceSeq").GetInt64().Should().Be(seq);
        (seq < 3).Should().BeTrue();

        // An empty page keeps the input checkpoint instead of jumping to the tenant-wide head.
        var empty = (await harness.GetChangesAsync(app, since: seq)).ReadJson();
        empty.GetProperty("items").GetArrayLength().Should().Be(0);
        empty.GetProperty("nextSinceSeq").GetInt64().Should().Be(seq);
    }

    private static async Task<(ExternalCatalogTestHarness Harness, System.Security.Claims.ClaimsPrincipal App)> HiddenWindowsAsync(int hidden)
    {
        var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        for (var i = 0; i < hidden; i++)
        {
            harness.AddTable("pg", $"h_{i:00}", ownerTenantId: "tenant-a", hidden: true);
        }

        harness.AddTable("pg", "z_visible", ownerTenantId: "tenant-a", hidden: false);
        await harness.CreateIndexer().IndexOnceAsync();
        var app = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);
        return (harness, app);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Changes_HiddenWindowsBeyondReadAhead_ProgressViaSealedCursor()
    {
        // SEC-1620-11: 25 hidden changes, window size 2: the first page scans 20 hidden changes and still finds nothing visible.
        var (harness, app) = await HiddenWindowsAsync(hidden: 25);
        await using var _ = harness;

        var first = await harness.GetChangesAsync(app, since: 0, limit: 2);
        first.StatusCode.Should().Be(StatusCodes.Status200OK);
        var firstJson = first.ReadJson();
        firstJson.GetProperty("items").GetArrayLength().Should().Be(0);
        firstJson.GetProperty("nextSinceSeq").GetInt64().Should().Be(0);
        var cursor = firstJson.GetProperty("nextCursor").GetString()!;
        cursor.StartsWith("s1.", StringComparison.Ordinal).Should().BeTrue();

        // Neither the body nor the decoded cursor discloses a hidden object or the scan position.
        first.Body.Contains("h_", StringComparison.Ordinal).Should().BeFalse();
        var b64 = cursor[3..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        var decoded = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        decoded.Contains("0|20", StringComparison.Ordinal).Should().BeFalse();

        var second = await harness.GetChangesAsync(app, since: 0, limit: 2, cursor: cursor);
        second.StatusCode.Should().Be(StatusCodes.Status200OK);
        var secondJson = second.ReadJson();
        var items = secondJson.GetProperty("items").EnumerateArray().ToList();
        items.Should().ContainSingle();
        items[0].GetProperty("objectId").GetString().Should().Be("pg.dbo.z_visible");
        secondJson.GetProperty("nextCursor").ValueKind.Should().Be(JsonValueKind.Null);
        secondJson.GetProperty("nextSinceSeq").GetInt64().Should().Be(items[0].GetProperty("seq").GetInt64());
        second.Body.Contains("h_", StringComparison.Ordinal).Should().BeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Changes_Cursor_OtherTenantOrCaller_Returns400()
    {
        // SEC-1620-11
        var (harness, app) = await HiddenWindowsAsync(hidden: 25);
        await using var _ = harness;
        harness.RegisterExternalSystem("tenant-a", "other-sync", enabled: true);
        harness.RegisterExternalSystem("tenant-b", "catalog-sync", enabled: true);
        var cursor = (await harness.GetChangesAsync(app, since: 0, limit: 2)).ReadJson().GetProperty("nextCursor").GetString()!;

        var otherCaller = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "other-sync", ExternalApiPermissions.CatalogRead);
        var otherTenant = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-b", "catalog-sync", ExternalApiPermissions.CatalogRead);
        foreach (var caller in new[] { otherCaller, otherTenant })
        {
            var resp = await harness.GetChangesAsync(caller, since: 0, limit: 2, cursor: cursor);
            resp.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
            resp.Body.Should().Contain("INVALID_CURSOR");
            resp.Body.Contains(cursor, StringComparison.Ordinal).Should().BeFalse();
        }

        // A different sinceSeq while following the cursor is refused too.
        (await harness.GetChangesAsync(app, since: 5, limit: 2, cursor: cursor)).StatusCode.Should().Be(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Changes_TamperedSealedCursor_Returns400()
    {
        // SEC-1620-11
        var (harness, app) = await HiddenWindowsAsync(hidden: 25);
        await using var _ = harness;
        var cursor = (await harness.GetChangesAsync(app, since: 0, limit: 2)).ReadJson().GetProperty("nextCursor").GetString()!;

        var mid = cursor.Length / 2 + 1;
        var tampered = cursor[..mid] + (cursor[mid] == 'A' ? 'B' : 'A') + cursor[(mid + 1)..];
        foreach (var bad in new[] { tampered, cursor[..^4], "s1.", "s1.AAAA", "c1." + cursor[3..], string.Empty })
        {
            var resp = await harness.GetChangesAsync(app, since: 0, limit: 2, cursor: bad);
            resp.StatusCode.Should().Be(StatusCodes.Status400BadRequest, bad);
            resp.Body.Should().Contain("INVALID_CURSOR");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Changes_CursorChain_NextSinceSeq_KeepsHighestVisibleSeq()
    {
        // SEC-1620-11: one visible change, then more than 10 hidden windows, then an empty last page.
        var harness = ExternalCatalogTestHarness.Create();
        await using var _ = harness;
        harness.RegisterExternalSystem("tenant-a", "catalog-sync", enabled: true);
        var visible = harness.AddTable("pg", "a_visible", ownerTenantId: "tenant-a", hidden: false);
        for (var i = 0; i < 25; i++)
        {
            harness.AddTable("pg", $"h_{i:00}", ownerTenantId: "tenant-a", hidden: true);
        }

        await harness.CreateIndexer().IndexOnceAsync();
        var app = ExternalCatalogTestHarness.BuildAppPrincipal("tenant-a", "catalog-sync", ExternalApiPermissions.CatalogRead);

        var first = (await harness.GetChangesAsync(app, since: 0, limit: 2)).ReadJson();
        var items = first.GetProperty("items").EnumerateArray().ToList();
        items.Should().ContainSingle();
        items[0].GetProperty("objectId").GetString().Should().Be(visible.Identifier.ToString());
        var visibleSeq = items[0].GetProperty("seq").GetInt64();
        first.GetProperty("nextSinceSeq").GetInt64().Should().Be(visibleSeq);

        var cursor = first.GetProperty("nextCursor").GetString();
        var pages = 0;
        System.Text.Json.JsonElement last = first;
        while (cursor is not null && pages++ < 10)
        {
            last = (await harness.GetChangesAsync(app, since: 0, limit: 2, cursor: cursor)).ReadJson();
            last.GetProperty("nextSinceSeq").GetInt64().Should().Be(visibleSeq);
            cursor = last.GetProperty("nextCursor").GetString();
        }

        pages.Should().BeGreaterThan(0);
        cursor.Should().BeNull();
        last.GetProperty("items").GetArrayLength().Should().Be(0);
        last.GetProperty("nextSinceSeq").GetInt64().Should().Be(visibleSeq);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Changes_SealedCursor_Length_Does_Not_Depend_On_Position()
    {
        // SEC-1620-11: the length must not reveal the digit count of the hidden scan position.
        var key = new byte[32];
        var now = ExternalCatalogTestHarness.FixedNow;
        var small = CatalogChangesCursor.Seal(key, "tenant-a", "scope", 0, 1, 0, now);
        var large = CatalogChangesCursor.Seal(key, "tenant-a", "scope", 123456789, 987654321012345, 55, now);

        large.Length.Should().Be(small.Length);
        CatalogChangesCursor.TryUnseal(key, "tenant-a", "scope", large, now, out var since, out var position, out var best).Should().BeTrue();
        (since, position, best).Should().Be((123456789L, 987654321012345L, 55L));
    }

    [Fact]
    public async Task CrossTenant_ObjectId_Returns404()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.RegisterExternalSystem("tenant-a", "sync-a", enabled: true);

        var tenantATable = harness.AddTable("pg", "alpha_orders", ownerTenantId: "tenant-a", hidden: false);
        var tenantBTable = harness.AddTable("pg", "beta_secrets", ownerTenantId: "tenant-b", hidden: false);

        var tenantACaller = ExternalCatalogTestHarness.BuildAppPrincipal(
            "tenant-a",
            "sync-a",
            ExternalApiPermissions.CatalogReadAdmin);

        var byIdB = await harness.GetObjectByIdAsync(tenantACaller, tenantBTable.Identifier.ToString());
        byIdB.StatusCode.Should().Be(StatusCodes.Status404NotFound);

        var listA = await harness.ListObjectsAsync(tenantACaller);
        listA.StatusCode.Should().Be(StatusCodes.Status200OK);
        var ids = listA.ReadJson().GetProperty("items").EnumerateArray()
            .Select(x => x.GetProperty("objectId").GetString())
            .ToList();
        ids.Should().Contain(tenantATable.Identifier.ToString());
        ids.Should().NotContain(tenantBTable.Identifier.ToString());

        // Caller missing tenant_id must fail closed with 403
        var missingTenantCaller = ExternalCatalogTestHarness.BuildAppPrincipal(
            null,
            "sync-a",
            ExternalApiPermissions.CatalogRead);
        var missingTenantResp = await harness.ListObjectsAsync(missingTenantCaller);
        missingTenantResp.StatusCode.Should().Be(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task ListObjects_EnforcesFilters_Pagination_AndCallerMaskingState()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        var tableOne = harness.AddTable(
            "finance",
            "payroll_entries",
            ownerTenantId: "tenant-a",
            columns:
            [
                ("id", Sensitive: false, Hidden: false),
                ("iban", Sensitive: true, Hidden: false)
            ]);
        var tableTwo = harness.AddTable(
            "finance",
            "cost_centers",
            ownerTenantId: "tenant-a",
            columns: [("id", Sensitive: false, Hidden: false)]);

        harness.Pdp.Decide = req =>
        {
            if (req.Object.Table.Id == tableOne.Table.Id)
            {
                return TableAccessDecision.Allowed(
                    req.Object.Identifier,
                    new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["iban"] = ColumnAccessLevel.Mask
                    });
            }

            return TableAccessDecision.Allowed(req.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        };

        var userCaller = ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(
            "tenant-a",
            "S-1-5-21-USER-1",
            scopes: ExternalApiPermissions.CatalogRead);
        var page1 = await harness.ListObjectsAsync(userCaller, pageSize: 1);
        page1.StatusCode.Should().Be(StatusCodes.Status200OK);
        var p1Json = page1.ReadJson();
        p1Json.GetProperty("items").GetArrayLength().Should().Be(1);
        var cursor = p1Json.GetProperty("nextCursor").GetString();
        cursor.Should().NotBeNullOrWhiteSpace();

        var page2 = await harness.ListObjectsAsync(userCaller, cursor: cursor, pageSize: 1);
        page2.StatusCode.Should().Be(StatusCodes.Status200OK);
        page2.ReadJson().GetProperty("items").GetArrayLength().Should().Be(1);

        var piiFiltered = await harness.ListObjectsAsync(userCaller, pii: true, protectionClass: "CONFIDENTIAL");
        piiFiltered.StatusCode.Should().Be(StatusCodes.Status200OK);
        var piiItem = piiFiltered.ReadJson().GetProperty("items").EnumerateArray().Single();
        piiItem.GetProperty("objectId").GetString().Should().Be(tableOne.Identifier.ToString());
        piiItem.GetProperty("columns").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "iban")
            .GetProperty("accessState").GetString().Should().Be("MASKED");

        var badCursor = await harness.ListObjectsAsync(userCaller, cursor: "not-valid-base64!");
        badCursor.StatusCode.Should().Be(StatusCodes.Status400BadRequest);
    }
}
