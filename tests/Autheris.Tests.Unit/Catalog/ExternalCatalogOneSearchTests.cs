namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog.Discovery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class ExternalCatalogOneSearchTests
{
    private const string Tenant = "tenant-a";
    private const string UserSid = "S-1-ONE-SEARCH";

    private static ClaimsPrincipal User() =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(Tenant, UserSid, scopes: "Apps.Read");

    private static List<string?> Ids(JsonElement page) =>
        page.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("objectId").GetString()).ToList();

    [Fact]
    public async Task CatalogObjects_MultiTermQuery_MatchesNonContiguousTerms_AndMatchesFacets()
    {
        await using var harness = ExternalCatalogTestHarness.Create();
        harness.AddTable("sales", "auftrags_position", columns: [("kunden_nr", false, false)]);
        harness.AddTable("hr", "mitarbeiter", columns: [("personal_id", false, false)]);

        var page = (await harness.ListObjectsAsync(User(), q: "auftrag kunde")).ReadJson();
        Ids(page).ShouldBe(["sales.dbo.auftrags_position"]);
        page.GetProperty("totalCount").GetInt32().ShouldBe(1);

        var facets = (await harness.GetFacetsAsync(User(), q: "auftrag kunde")).ReadJson();
        facets.GetProperty("totalCount").GetInt32().ShouldBe(1);
        facets.GetProperty("domains").EnumerateArray().ShouldHaveSingleItem().GetProperty("domain").GetString().ShouldBe("sales");
    }

    [Fact]
    public async Task CatalogObjects_UsesSearchIndex_SupportsRelevanceSortAndCursorBinding()
    {
        var tables = new FakeDiscoveryTableRepository();
        var t1 = DiscoveryTestBuilder.MakeTable("sales", "alpha_orders", ownerTenantId: Tenant);
        var t2 = DiscoveryTestBuilder.MakeTable("sales", "beta_orders", ownerTenantId: Tenant);
        var t3 = DiscoveryTestBuilder.MakeTable("hr", "gamma_orders", ownerTenantId: Tenant);
        tables.Tables.AddRange([t1, t2, t3]);

        var searchEngine = Substitute.For<ICatalogSearchEngine>();
        searchEngine.IsIndexReady.Returns(true);
        searchEngine.SearchAsync(
                Arg.Any<CatalogSearchQuery>(),
                Arg.Any<Func<TableIdentifier, bool>>(),
                Arg.Any<Func<TableIdentifier, bool>?>(),
                Arg.Any<CancellationToken>())
            .Returns(callInfo =>
            {
                var pred = callInfo.ArgAt<Func<TableIdentifier, bool>>(1);
                var hits = new[]
                {
                    new CatalogSearchHit(t3.Identifier, "hr", "Gamma", null, "en", 0.99, null, 0.99, ["orders"], [], [], "NORMAL", "GRANTED"),
                    new CatalogSearchHit(t1.Identifier, "sales", "Alpha", null, "en", 0.70, null, 0.70, ["orders"], [], [], "NORMAL", "GRANTED"),
                    new CatalogSearchHit(t2.Identifier, "sales", "Beta", null, "en", 0.50, null, 0.50, ["orders"], [], [], "NORMAL", "GRANTED")
                };
                return hits.Where(h => pred(h.TableIdentifier)).ToList();
            });

        var opts = Options.Create(new GatewayOptions());
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            opts,
            Options.Create(new CatalogDiscoveryOptions()),
            searchEngine: searchEngine,
            logger: NullLogger<DiscoveryService>.Instance);

        var reader = new ExternalCatalogReader(
            tables,
            discovery,
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryOwnershipRepository(),
            Substitute.For<Autheris.Application.ConsentRequests.IConsentWorkflowConfigRepository>(),
            Substitute.For<ICatalogChangeStore>(),
            opts,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var user = User();
        var tenantId = new TenantId(Tenant);

        // Relevance sort page 1 (size 2) -> hr.dbo.gamma_orders, sales.dbo.alpha_orders
        var p1 = await reader.ListObjectsAsync(user, tenantId, new ExternalCatalogListQuery(Q: "orders", Mode: "keyword", Sort: "relevance", PageSize: 2));
        p1.IsSuccess.ShouldBeTrue();
        p1.Value!.TotalCount.ShouldBe(3);
        p1.Value.Items.Select(i => i.ObjectId).ShouldBe(["hr.dbo.gamma_orders", "sales.dbo.alpha_orders"]);
        p1.Value.NextCursor.ShouldNotBeNull();

        // Relevance sort page 2 -> sales.dbo.beta_orders
        var p2 = await reader.ListObjectsAsync(user, tenantId, new ExternalCatalogListQuery(Q: "orders", Mode: "keyword", Sort: "relevance", Cursor: p1.Value.NextCursor, PageSize: 2));
        p2.IsSuccess.ShouldBeTrue();
        p2.Value!.Items.Select(i => i.ObjectId).ShouldBe(["sales.dbo.beta_orders"]);
        p2.Value.NextCursor.ShouldBeNull();

        // Replaying relevance cursor with sort=id must fail with INVALID_CURSOR
        var mismatch = await reader.ListObjectsAsync(user, tenantId, new ExternalCatalogListQuery(Q: "orders", Mode: "keyword", Sort: "id", Cursor: p1.Value.NextCursor, PageSize: 2));
        mismatch.IsSuccess.ShouldBeFalse();
        mismatch.Error!.Code.ShouldBe("INVALID_CURSOR");

        // Invalid sort / mode must fail with 400 INVALID_QUERY
        var badSort = await reader.ListObjectsAsync(user, tenantId, new ExternalCatalogListQuery(Q: "orders", Sort: "bogus"));
        badSort.IsSuccess.ShouldBeFalse();
        badSort.Error!.StatusCode.ShouldBe(400);

        var badMode = await reader.ListObjectsAsync(user, tenantId, new ExternalCatalogListQuery(Q: "orders", Mode: "bogus"));
        badMode.IsSuccess.ShouldBeFalse();
        badMode.Error!.StatusCode.ShouldBe(400);

        // Facets with q and mode match the filtered count
        var facets = await reader.GetFacetsAsync(user, tenantId, accessStatus: null, q: "orders", mode: "keyword");
        facets.IsSuccess.ShouldBeTrue();
        facets.Value!.TotalCount.ShouldBe(3);
    }

    [Fact]
    public async Task McpListDatasets_MultiTermSearch_MatchesConsistentlyWithCatalogSearch()
    {
        var tables = new FakeDiscoveryTableRepository();
        var t1 = DiscoveryTestBuilder.MakeTable("sales", "auftrags_position", ownerTenantId: Tenant, columns: [("kunden_nr", false, false)]);
        var t2 = DiscoveryTestBuilder.MakeTable("hr", "mitarbeiter", ownerTenantId: Tenant, columns: [("personal_id", false, false)]);
        tables.Tables.AddRange([t1, t2]);

        var opts = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var consents = new FakeDiscoveryConsentRepository();
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            consents,
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            opts,
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance);

        var mcp = new McpDatasetCatalog(
            tables,
            consents,
            Substitute.For<IGatewayExecutionService>(),
            options: opts,
            discoveryService: discovery);

        var res = await mcp.ListDatasetsAsync(User(), search: "auftrag kunde", domain: null);
        res.Datasets.ShouldHaveSingleItem().Id.ShouldBe("sales.dbo.auftrags_position");
    }

    [Fact]
    public async Task McpListDatasets_WhenSearchIndexIsReadyButEmpty_FallsBackToVisibleTextMatching()
    {
        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.Add(DiscoveryTestBuilder.MakeTable("default", "mcp_cranes", ownerTenantId: Tenant));

        var emptyReadyIndex = Substitute.For<ICatalogSearchEngine>();
        emptyReadyIndex.IsIndexReady.Returns(true);
        emptyReadyIndex.IndexedTableCount.Returns(0);

        var opts = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
        var consents = new FakeDiscoveryConsentRepository();
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            consents,
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            opts,
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance,
            searchEngine: emptyReadyIndex);

        var mcp = new McpDatasetCatalog(
            tables,
            consents,
            Substitute.For<IGatewayExecutionService>(),
            options: opts,
            discoveryService: discovery);

        var res = await mcp.ListDatasetsAsync(User(), search: "crane", domain: null);
        res.Datasets.ShouldHaveSingleItem().Id.ShouldBe("default.dbo.mcp_cranes");
    }

    [Theory]
    [InlineData("ready-empty")]
    [InlineData("indexed-mcp-cranes")]
    [InlineData("indexed-other-table")]
    [InlineData("not-ready")]
    public async Task McpListDatasets_ExactMcpE2eSetup_FindsMcpCranesAcrossSearchEngineStates(string state)
    {
        var cranesId = new TableIdentifier("default", "main", "mcp_cranes");
        var cranes = new TableMetadata
        {
            Identifier = cranesId,
            OwnerTenantId = new TenantId("tenant_mcp"),
            Table = new Table
            {
                Id = Guid.NewGuid(),
                DisplayName = "mcp_cranes",
                TableName = "mcp_cranes",
                SchemaName = "main",
                SourceType = "PostgreSql",
                SourceName = "default",
                Description = "Crane fleet",
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer", Description = "Key" },
                new TableColumn { ColumnName = "serial_number", DataType = "varchar", Description = "Serial number" },
                new TableColumn { ColumnName = "crane_type", DataType = "varchar", Description = "Crane type" },
                new TableColumn { ColumnName = "tonnage", DataType = "integer", Description = "Lifting capacity in t" },
                new TableColumn { ColumnName = "owner_email", DataType = "varchar", Description = "Owner contact" }
            ]
        }.WithPii("owner_email");

        var tables = new FakeDiscoveryTableRepository();
        tables.Tables.Add(cranes);

        var consents = new FakeDiscoveryConsentRepository();
        consents.Active.Add(new Consent
        {
            TableId = cranes.Table.Id,
            TableIdentifier = cranesId,
            TenantId = new TenantId("tenant_mcp"),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-1-5-MCP-E2E-USER"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "serial_number", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "crane_type", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "tonnage", AccessLevel = ColumnAccessLevel.Clear }
            ]
        });

        var engine = new CatalogSearchEngine(
            Substitute.For<ILocalEmbeddingGenerator>(),
            Options.Create(new CatalogSearchOptions()),
            NullLogger<CatalogSearchEngine>.Instance);

        if (state == "ready-empty")
        {
            await engine.RebuildIndexAsync([], CancellationToken.None);
        }
        else if (state == "indexed-mcp-cranes")
        {
            await engine.RebuildIndexAsync([cranes], CancellationToken.None);
        }
        else if (state == "indexed-other-table")
        {
            var other = DiscoveryTestBuilder.MakeTable("other", "unrelated_table", ownerTenantId: "tenant_mcp");
            await engine.RebuildIndexAsync([other], CancellationToken.None);
        }

        var opts = Options.Create(new GatewayOptions());
        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            consents,
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            opts,
            Options.Create(new CatalogDiscoveryOptions()),
            logger: NullLogger<DiscoveryService>.Instance,
            searchEngine: engine);

        var mcp = new McpDatasetCatalog(
            tables,
            consents,
            Substitute.For<IGatewayExecutionService>(),
            options: opts,
            discoveryService: discovery);

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, "S-1-5-MCP-E2E-USER"),
            new Claim("sid", "S-1-5-MCP-E2E-USER"),
            new Claim("tid", "tenant_mcp"),
            new Claim("tenant_id", "tenant_mcp"),
            new Claim(ClaimTypes.Role, "Reader")
        ], "Test"));

        var res = await mcp.ListDatasetsAsync(principal, search: "crane", domain: null);
        res.Datasets.Select(d => d.Id).ShouldBe(["default.main.mcp_cranes"], res.Guidance);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("sales")]
    public async Task CatalogSearch_WhenTableIsNotIndexedYet_MatchesItLikeTheListingSearch(string? domain)
    {
        var tables = new FakeDiscoveryTableRepository();
        var indexed = DiscoveryTestBuilder.MakeTable("sales", "alpha_orders", ownerTenantId: Tenant);
        var fresh = DiscoveryTestBuilder.MakeTable("sales", "beta_orders", ownerTenantId: Tenant);
        var freshOtherDomain = DiscoveryTestBuilder.MakeTable("hr", "gamma_orders", ownerTenantId: Tenant);
        var freshNoMatch = DiscoveryTestBuilder.MakeTable("sales", "customers", ownerTenantId: Tenant);
        tables.Tables.AddRange([indexed, fresh, freshOtherDomain, freshNoMatch]);

        // The index was built before the fresh tables were registered: it only knows alpha_orders.
        var staleIndex = Substitute.For<ICatalogSearchEngine>();
        staleIndex.IsIndexReady.Returns(true);
        staleIndex.IndexedTableCount.Returns(1);
        staleIndex.ContainsTable(Arg.Any<TableIdentifier>()).Returns(ci => ci.Arg<TableIdentifier>().Equals(indexed.Identifier));
        staleIndex.SearchAsync(
                Arg.Any<CatalogSearchQuery>(),
                Arg.Any<Func<TableIdentifier, bool>>(),
                Arg.Any<Func<TableIdentifier, bool>?>(),
                Arg.Any<CancellationToken>())
            .Returns(ci => ci.ArgAt<Func<TableIdentifier, bool>>(1)(indexed.Identifier)
                ? new List<CatalogSearchHit>
                {
                    new(indexed.Identifier, "sales", "Alpha", null, "en", 0.9, null, 0.9, ["orders"], [], [], "NORMAL", "GRANTED")
                }
                : []);

        var discovery = new DiscoveryService(
            tables,
            FakeAccessDecisionPoint.AllowAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions()),
            searchEngine: staleIndex,
            logger: NullLogger<DiscoveryService>.Instance);

        var hits = await discovery.SearchAsync(
            "orders",
            new DiscoverySearchOptions(Domain: domain, Limit: 10, Mode: "keyword", Surface: DiscoverySurface.Search),
            DiscoveryTestBuilder.Caller(User()));

        // Index hits come first; the not yet indexed matches follow in catalog order.
        string[] expected = domain is null
            ? ["sales.dbo.alpha_orders", "hr.dbo.gamma_orders", "sales.dbo.beta_orders"]
            : ["sales.dbo.alpha_orders", "sales.dbo.beta_orders"];
        hits.Select(h => $"{h.Domain}.{h.Schema}.{h.Name}").ShouldBe(expected);
    }
}
