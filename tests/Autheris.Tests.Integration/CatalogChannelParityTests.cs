namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

/// <summary>
/// WP-0 (PLAN-GOV-111 M-12, T-W0-5, T-W0-6): the REST catalog and the MCP tools show a consent-less caller nothing, a consented caller only the
/// consented columns, and a tenant-B GovernanceAdmin nothing of tenant A, over the real pipeline (authentication, authorization policies, DI) on SQLite.
/// The test authentication handler issues a tenant claim for every request (the legacy single tenant when no tenant header is sent), so
/// a request without <c>X-Test-Tenant</c> is a principal without a real tenant claim.
/// </summary>
public sealed class CatalogChannelParityTests : IClassFixture<CatalogChannelParityTests.HostFixture>
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private static readonly TableIdentifier OrdersA = new("dom_a", "main", "orders_a");
    private static readonly TableIdentifier InvoicesB = new("dom_b", "main", "invoices_b");

    public sealed class HostFixture : IDisposable
    {
        public WebApplicationFactory<Program> Root { get; } = new();
        public WebApplicationFactory<Program> MultiFactory { get; }
        public WebApplicationFactory<Program> TierFactory { get; }
        public bool MultiSeeded { get; set; }
        public bool TierSeeded { get; set; }

        public HostFixture()
        {
            MultiFactory = Configure(Root, "Multi");
            TierFactory = Configure(Root, "Multi", SummaryT.ToString().ToLowerInvariant(), FullT.ToString().ToLowerInvariant(), HiddenT.ToString().ToLowerInvariant());
        }

        public void Dispose()
        {
            TierFactory.Dispose();
            MultiFactory.Dispose();
            Root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }

    private readonly HostFixture _fixture;
    private WebApplicationFactory<Program> _factory => _fixture.MultiFactory;

    public CatalogChannelParityTests(HostFixture fixture)
    {
        _fixture = fixture;
    }

    private static WebApplicationFactory<Program> Configure(
        WebApplicationFactory<Program> factory, string tenancyMode, params string[] sharedTables) =>
        factory.WithWebHostBuilder(b =>
        {
            for (var i = 0; i < sharedTables.Length; i++)
            {
                b.UseSetting($"Gateway:Catalog:SharedTables:{i}", sharedTables[i]);
            }

            // the fixture domains double as their logical sources; a source that is not enabled is hidden (issue #1640)
            b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_a");
            b.UseSetting("Gateway:DataSources:Allowlist:1", "dom_b");
            b.UseSetting("Gateway:DataSources:Allowlist:2", "dom_s");
            b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
            b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("HostFixture"));
            b.UseSetting("Gateway:Mcp:Enabled", "true");
            b.UseSetting("Gateway:Mcp:EndpointPath", "/mcp");
            if (tenancyMode == "Single")
            {
                b.UseSetting("Gateway:Tenancy:DefaultTenantId", "default-tenant");
            }
            else
            {
                // appsettings.Development.json configures D; a Multi host has none (an empty value is rejected, so the key is nulled).
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
            }

        });

    private static async Task SeedAsync(WebApplicationFactory<Program> factory)
    {
        using var scope = factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        foreach (var (id, description) in new[] { (OrdersA, "Orders of tenant A"), (InvoicesB, "Invoices of tenant B") })
        {
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table { Id = Guid.NewGuid(), DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", SourceName = id.Domain, Description = description },
                Identifier = id,
                Columns = new List<TableColumn>
                {
                    new() { ColumnName = "id", DataType = "integer" },
                    new() { ColumnName = "amount", DataType = "integer" },
                    new() { ColumnName = "secret_note", DataType = "varchar" }
                }
            });
        }

        await ConsentAsync(repo, OrdersA, "S-A-USER", TenantA, "id", "amount");
        await ConsentAsync(repo, InvoicesB, "S-B-OWNER", TenantB);
    }

    private static async Task ConsentAsync(IGovernanceRepository repo, TableIdentifier id, string sid, string tenant, params string[] columns)
    {
        var meta = await repo.GetTableMetadataAsync(id);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = meta!.Table.Id,
            TableIdentifier = id,
            TenantId = new TenantId(tenant),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(sid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = columns.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
        });
    }

    private async Task<HttpClient> ClientAsync(string sid, string? tenant, string roles, WebApplicationFactory<Program>? factory = null)
    {
        if (!_fixture.MultiSeeded && factory == null)
        {
            await SeedAsync(_factory);
            _fixture.MultiSeeded = true;
        }

        var client = (factory ?? _factory).CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        if (tenant != null)
        {
            client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        }

        return client;
    }

    private static async Task<string> BodyAsync(HttpResponseMessage response) => await response.Content.ReadAsStringAsync();

    private static string WithoutRequestIdentity(string problemJson)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(problemJson);
        return string.Join("|", doc.RootElement.EnumerateObject()
            .Where(p => p.Name is not ("instance" or "correlationId" or "traceId"))
            .Select(p => p.Name + "=" + p.Value));
    }

    [Fact]
    public async Task Rest_ConsentlessCaller_SeesNothing_AndDetailIsA404()
    {
        var client = await ClientAsync("S-B-USER", TenantB, "Reader");

        var list = await client.GetAsync("/api/v1/catalog/datasets");
        list.StatusCode.ShouldBe(HttpStatusCode.OK);
        // Fail-closed discovery: ungranted tables in Unassigned (OnRequest) and foreign tenants' tables stay hidden.
        var listBody = await BodyAsync(list);
        listBody.ShouldNotContain("orders_a");
        listBody.ShouldNotContain("invoices_b");
        (await client.GetAsync("/api/v1/catalog/datasets/dom_b.main.invoices_b")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await client.GetAsync("/api/v1/catalog/datasets/dom_a.main.orders_a")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await client.GetAsync("/api/v1/catalog/datasets/dom_a.main.does_not_exist")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await BodyAsync(await client.GetAsync("/api/v1/catalog/search?q=orders"))).ShouldBe("[]");
    }

    [Fact]
    public async Task Rest_ConsentedCaller_SeesOnlyConsentedTableAndColumns()
    {
        var client = await ClientAsync("S-A-USER", TenantA, "Reader");

        var list = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        list.ShouldContain("orders_a");
        list.ShouldNotContain("invoices_b");

        var detail = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets/dom_a.main.orders_a"));
        var states = MaskingStatesOf(detail);
        states["id"].ShouldBe("Clear");
        states["amount"].ShouldBe("Clear");
        states.ShouldNotContainKey("secret_note");

        var search = await BodyAsync(await client.GetAsync("/api/v1/catalog/search?q=secret_note"));
        search.ShouldNotContain("secret_note");
    }

    [Fact]
    public async Task Datasources_AdminOnly_NonAdmin403_LegacyIdTenantAdminConfined_TenantAdminConfined_ClusterAdminSeesAll()
    {
        (await (await ClientAsync("S-A-USER", TenantA, "Reader")).GetAsync("/api/v1/catalog/datasources")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // WP-DT-4: a truly tenant-less principal (Multi, no default tenant) is refused at the gate (S6); the legacy id carried as an explicit
        // tenant claim is an ordinary tenant, so its GovernanceAdmin is a confined tenant administrator.
        (await (await ClientAsync("S-ADM", null, "GovernanceAdmin")).GetAsync("/api/v1/catalog/datasources")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var legacyTenantAdmin = await (await ClientAsync("S-ADM", "default-tenant", "GovernanceAdmin")).GetAsync("/api/v1/catalog/datasources");
        legacyTenantAdmin.StatusCode.ShouldBe(HttpStatusCode.OK);
        var legacyBody = await BodyAsync(legacyTenantAdmin);
        legacyBody.ShouldNotContain("dom_a");
        legacyBody.ShouldNotContain("dom_b");

        var tenantAdmin = await BodyAsync(await (await ClientAsync("S-B-ADM", TenantB, "GovernanceAdmin")).GetAsync("/api/v1/catalog/datasources"));
        tenantAdmin.ShouldContain("dom_b");
        tenantAdmin.ShouldNotContain("dom_a");

        var cluster = await BodyAsync(await (await ClientAsync("S-ROOT", TenantA, "ClusterAdmin")).GetAsync("/api/v1/catalog/datasources"));
        cluster.ShouldContain("dom_a");
        cluster.ShouldContain("dom_b");
    }

    [Fact]
    public async Task TenantBGovernanceAdmin_Multi_RestAndMcp_ShowNoTenantATable()
    {
        var client = await ClientAsync("S-B-ADM", TenantB, "GovernanceAdmin");

        var list = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        list.ShouldContain("invoices_b");
        list.ShouldNotContain("orders_a");
        (await client.GetAsync("/api/v1/catalog/datasets/dom_a.main.orders_a")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        await using var mcp = await McpTestClient.ConnectAsync(client);
        var (listError, mcpList) = await McpTestClient.CallJsonAsync(mcp, "list_datasets", new { });
        listError.ShouldBeFalse(mcpList.ToString());
        mcpList.GetProperty("datasets").EnumerateArray().Select(d => d.GetProperty("id").GetString()).ShouldBe(["dom_b.main.invoices_b"]);
    }

    [Fact]
    public async Task McpTools_ListDatasources_AdminOnly_SearchCatalogFiltered()
    {
        var user = await ClientAsync("S-A-USER", TenantA, "Reader");
        await using (var mcp = await McpTestClient.ConnectAsync(user))
        {
            var (_, forbidden) = await McpTestClient.CallAsync(mcp, "list_datasources", new { });
            forbidden.ShouldContain("Forbidden");

            var (_, search) = await McpTestClient.CallAsync(mcp, "search_catalog", new { query = "invoices" });
            search.ShouldNotContain("invoices_b");
        }

        var cluster = await ClientAsync("S-ROOT", TenantA, "ClusterAdmin");
        await using var adminMcp = await McpTestClient.ConnectAsync(cluster);
        var (_, sources) = await McpTestClient.CallAsync(adminMcp, "list_datasources", new { });
        sources.ShouldContain("dom_a");
        sources.ShouldContain("dom_b");
    }

    [Fact]
    public async Task DefaultTenant_GovernanceAdminWithoutTenantClaim_SeesTheWholeCatalog()
    {
        using var single = Configure(_fixture.Root, "Single");
        await SeedAsync(single);
        var client = await ClientAsync("S-ADM", null, "GovernanceAdmin", single);
        var list = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        list.ShouldContain("orders_a");
        list.ShouldContain("invoices_b");
        (await client.GetAsync("/api/v1/catalog/datasources")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    // ---- Issue #111 (F-C7): tier fixtures seeded through the repository, one leak matrix per channel ----

    private static readonly TableIdentifier SummaryT = new("dom_s", "main", "sum_t");
    private static readonly TableIdentifier FullT = new("dom_s", "main", "full_t");
    private static readonly TableIdentifier HiddenT = new("dom_s", "main", "hid_t");
    private static readonly TableIdentifier UnsharedFullT = new("dom_s", "main", "unshared_full_t");

    private static async Task SeedTiersAsync(
        WebApplicationFactory<Program> factory,
        TenantId? openDomainTenant = null,
        params TableIdentifier[] openTables)
    {
        using var scope = factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var admin = new Sid("S-ADMIN");
        var idsByTable = new Dictionary<TableIdentifier, Guid>();
        foreach (var id in new[] { SummaryT, FullT, HiddenT, UnsharedFullT })
        {
            var tableId = Guid.NewGuid();
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table { Id = tableId, DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", SourceName = id.Domain, Description = "Fixture " + id.TableName },
                Identifier = id,
                Columns = [new() { ColumnName = "id", DataType = "integer" }, new() { ColumnName = "tier_secret_col", DataType = "varchar" }]
            });
            idsByTable[id] = (await repo.GetTableMetadataAsync(id))!.Table.Id;
        }

        await repo.ChangeDatasetTagsAsync(SummaryT, ["finance"], [], admin);

        if (openDomainTenant is { } tenant && openTables.Length > 0)
        {
            var domains = scope.ServiceProvider.GetRequiredService<IGovernanceDomainRepository>();
            await CatalogVisibilitySeeding.SeedOpenDomainAsync(
                domains, tenant, admin, openTables.Select(t => idsByTable[t]).ToArray());
        }
    }


    private async Task<(WebApplicationFactory<Program> Factory, HttpClient User)> TierFactoryAsync(string mode = "Multi", string sid = "S-T-USER", string? tenant = TenantB, string roles = "Reader")
    {
        if (mode == "Multi")
        {
            if (!_fixture.TierSeeded)
            {
                await SeedTiersAsync(_fixture.TierFactory, new TenantId(TenantB), SummaryT, FullT, HiddenT);
                _fixture.TierSeeded = true;
            }

            return (_fixture.TierFactory, await ClientAsync(sid, tenant, roles, _fixture.TierFactory));
        }

        var factory = Configure(_fixture.Root, mode, SummaryT.ToString().ToLowerInvariant(), FullT.ToString().ToLowerInvariant(), HiddenT.ToString().ToLowerInvariant());
        await SeedTiersAsync(factory, new TenantId("default-tenant"), SummaryT, FullT, HiddenT);
        return (factory, await ClientAsync(sid, tenant, roles, factory));
    }

    // Authorized discovery (OD-19): the persisted tier is ignored; an in-scope table (shared, owned by the caller's tenant or consented
    // to it) is listed for every authenticated caller without any column the caller may not read (an ungranted table lists none). A table outside the
    // caller's tenant scope is absent and answers exactly like a nonexistent dataset.
    [Fact]
    public async Task Rest_Discovery_SharedTablesAreListedWithoutColumns_UnsharedTableIsOutOfScope()
    {
        var (_, client) = await TierFactoryAsync();

        var list = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        list.ShouldContain("sum_t");
        list.ShouldContain("full_t");
        list.ShouldContain("hid_t");
        list.ShouldNotContain("unshared_full_t");

        foreach (var shared in new[] { "sum_t", "full_t", "hid_t" })
        {
            var detail = await client.GetAsync("/api/v1/catalog/datasets/dom_s.main." + shared);
            detail.StatusCode.ShouldBe(HttpStatusCode.OK);
            MaskingStatesOf(await BodyAsync(detail)).ShouldBeEmpty();
        }

        var unshared = await client.GetAsync("/api/v1/catalog/datasets/dom_s.main.unshared_full_t");
        var missing = await client.GetAsync("/api/v1/catalog/datasets/dom_s.main.nothing_t");
        unshared.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        unshared.StatusCode.ShouldBe(missing.StatusCode);
        // Same problem document; only the per-request identifiers (instance path, correlation and trace id) differ.
        WithoutRequestIdentity(await BodyAsync(unshared)).ShouldBe(WithoutRequestIdentity(await BodyAsync(missing)));
    }

    [Fact]
    public async Task Rest_Discovery_ConsentedColumnIsClear_EveryOtherColumnIsAbsent_ForTheConsentedCallerOnly()
    {
        var (factory, client) = await TierFactoryAsync(sid: "S-T-CONSENTED");
        using (var scope = factory.Services.CreateScope())
        {
            await ConsentAsync(scope.ServiceProvider.GetRequiredService<IGovernanceRepository>(), HiddenT, "S-T-CONSENTED", TenantB, "id");
        }

        var granted = MaskingStatesOf(await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets/dom_s.main.hid_t")));
        granted["id"].ShouldBe("Clear");
        granted.ShouldNotContainKey("tier_secret_col");

        var other = await ClientAsync("S-T-OTHER", TenantB, "Reader", factory);
        MaskingStatesOf(await BodyAsync(await other.GetAsync("/api/v1/catalog/datasets/dom_s.main.hid_t"))).ShouldBeEmpty();
    }

    private static Dictionary<string, string> MaskingStatesOf(string detailJson)
    {
        using var doc = JsonDocument.Parse(detailJson);
        doc.RootElement.TryGetProperty("columns", out var columns).ShouldBeTrue(detailJson);
        return columns.EnumerateArray()
            .ToDictionary(c => c.GetProperty("name").GetString()!, c => c.GetProperty("maskingState").GetString()!);
    }

    [Fact]
    public async Task Admins_SeeEveryTier_Unnarrowed_LegacyIdTenantAdminInMultiIsConfined()
    {
        var (factory, _) = await TierFactoryAsync();
        var cluster = await ClientAsync("S-ROOT", TenantB, "ClusterAdmin", factory);
        var clusterList = await BodyAsync(await cluster.GetAsync("/api/v1/catalog/datasets"));
        clusterList.ShouldContain("hid_t");
        // The administrator sees the table, but a column is listed only when the caller holds access to it (no administrator bypass).
        var clusterDetail = await cluster.GetAsync("/api/v1/catalog/datasets/dom_s.main.sum_t");
        clusterDetail.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await BodyAsync(clusterDetail)).ShouldContain("sum_t");
        MaskingStatesOf(await BodyAsync(clusterDetail)).ShouldBeEmpty();

        // WP-DT-4: a truly tenant-less principal (Multi, no default tenant) is refused at the gate (S6, 403 TENANT_UNRESOLVED) ...
        var tenantless = await ClientAsync("S-ADM", null, "GovernanceAdmin", factory);
        (await tenantless.GetAsync("/api/v1/catalog/datasets")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // ... while the legacy id carried as an explicit tenant claim is an ordinary tenant and confined: no unshared table (a shared table
        // shows to a tenant administrator in every tier, as for any tenant).
        var claimless = await ClientAsync("S-ADM", "default-tenant", "GovernanceAdmin", factory);
        var claimlessList = await BodyAsync(await claimless.GetAsync("/api/v1/catalog/datasets"));
        claimlessList.ShouldNotContain("unshared_full_t");
        (await claimless.GetAsync("/api/v1/catalog/datasets/dom_s.main.unshared_full_t")).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DefaultTenant_EveryTableIsTierEligible_ClaimlessUserSeesSummaryAndFull()
    {
        using var single = Configure(_fixture.Root, "Single");
        await SeedTiersAsync(single);
        var client = await ClientAsync("S-T-USER", null, "Reader", single);

        // Unassigned tables remain hidden in the catalog-owner tenant until assigned to an Open or granted container.
        var before = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        before.ShouldNotContain("unshared_full_t");
        before.ShouldNotContain("sum_t");
        (await client.GetAsync("/api/v1/catalog/datasets/dom_s.main.unshared_full_t")).StatusCode.ShouldBe(HttpStatusCode.NotFound);

        using (var scope = single.Services.CreateScope())
        {
            var domains = scope.ServiceProvider.GetRequiredService<IGovernanceDomainRepository>();
            var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
            var ids = new List<Guid>();
            foreach (var id in new[] { SummaryT, FullT, HiddenT, UnsharedFullT })
            {
                ids.Add((await repo.GetTableMetadataAsync(id))!.Table.Id);
            }

            await CatalogVisibilitySeeding.SeedOpenDomainAsync(domains, new TenantId("default-tenant"), new Sid("S-ADMIN"), ids.ToArray());
        }

        var list = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets"));
        list.ShouldContain("unshared_full_t");
        list.ShouldContain("sum_t");
        list.ShouldContain("hid_t");
    }

    [Fact]
    public async Task DataAccess_PersistedSummaryOrFull_WithoutConsent_Dropped_OnTheDataPaths()
    {
        var (factory, _) = await TierFactoryAsync();
        using var scope = factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var consents = scope.ServiceProvider.GetRequiredService<IConsentRepository>();
        var tables = await repo.GetAllTablesAsync();
        var user = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-T-USER"),
            new System.Security.Claims.Claim("tenant_id", TenantB)
        ], "test"));

        var viaDefault = await Autheris.Application.Services.CatalogVisibility.VisibleTablesAsync(tables, user, new TenantId(TenantB), consents);

        viaDefault.ShouldBeEmpty();
    }

    // ---------------------------------------------------------------------------------------------------------------------------
    // #845 / #838: a column the caller has no access to is neither named nor counted on MCP or GraphQL (REST keeps its request-access listing).
    // ---------------------------------------------------------------------------------------------------------------------------

    private const string OrdersDataset = "dom_a.main.orders_a";
    private const string DeniedColumn = "secret_note";

    // Posts a GraphQL query and fails unless the call succeeded with a data payload, so an error body can never satisfy a ShouldNotContain.
    private static async Task<string> PostGraphQlAsync(HttpClient client, string query)
    {
        var response = await client.PostAsJsonAsync("/graphql", new { query });
        var body = await BodyAsync(response);
        response.IsSuccessStatusCode.ShouldBeTrue(body);
        body.ShouldContain("\"data\"");
        return body;
    }

    // One nested list per request keeps every query inside the cost budget; the bodies are joined so a single assertion covers all of them.
    private static async Task<string> PostGraphQlAllAsync(HttpClient client, params string[] queries)
    {
        var bodies = new List<string>(queries.Length);
        foreach (var query in queries)
        {
            bodies.Add(await PostGraphQlAsync(client, query));
        }

        return string.Join("\n", bodies);
    }

    private static Task<string> GraphQlCatalogAsync(HttpClient client) => PostGraphQlAllAsync(client,
        "query { catalog(first: 10) { tableName columnNames } }",
        "query { catalogObject(domain: \"dom_a\", schema: \"main\", name: \"orders_a\") { columnNames columns { name } } }");

    private static IReadOnlyList<string> SchemaColumnNames(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("tables")[0].GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()!).ToList();
    }

    [Fact]
    public async Task Parity_DeniedColumn_NotNamedOnRestFilteredMcpGetTableSchemaDescribeDatasetAndGraphQl()
    {
        var client = await ClientAsync("S-A-USER", TenantA, "Reader");

        MaskingStatesOf(await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets/" + OrdersDataset))).ShouldNotContainKey(DeniedColumn);
        (await GraphQlCatalogAsync(client)).ShouldNotContain(DeniedColumn);

        await using var mcp = await McpTestClient.ConnectAsync(client);
        var (_, schema) = await McpTestClient.CallAsync(mcp, "get_table_schema", new { dataset = OrdersDataset });
        var (_, describe) = await McpTestClient.CallAsync(mcp, "describe_dataset", new { dataset = OrdersDataset });
        var (_, permissions) = await McpTestClient.CallAsync(mcp, "get_my_permissions", new { dataset = OrdersDataset });
        schema.ShouldNotContain(DeniedColumn);
        describe.ShouldNotContain(DeniedColumn);
        permissions.ShouldNotContain(DeniedColumn);
        SchemaColumnNames(schema).ShouldContain("amount");
    }

    private static readonly TableIdentifier VaultA = new("dom_a", "main", "vault_a");
    private const string DeniedDescription = "zebracornmarker internal remark";

    private async Task SeedVaultTableAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        if (await repo.GetTableMetadataAsync(VaultA) != null)
        {
            return;
        }

        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = VaultA.TableName, TableName = VaultA.TableName, SchemaName = VaultA.Schema, SourceType = "PostgreSql", SourceName = VaultA.Domain, Description = "Ungranted vault" },
            Identifier = VaultA,
            Columns = new List<TableColumn>
            {
                new() { ColumnName = "id", DataType = "integer" },
                new() { ColumnName = DeniedColumn, DataType = "varchar", Description = DeniedDescription }
            }
        });

        // An Open domain exposes metadata of VaultA across channels while DeniedColumn remains absent on every channel.
        await OpenDomainSeeder.AssignToOpenDomainAsync(_factory.Services, new TenantId(TenantA), VaultA);
        await ConsentAsync(repo, VaultA, "S-A-OTHER", TenantA, "id");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeniedColumn_IsAbsentOnEveryChannel_ForGrantedAndUngrantedObject()
    {
        await SeedVaultTableAsync();
        const string vaultDataset = "dom_a.main.vault_a";
        var client = await ClientAsync("S-A-USER", TenantA, "Reader");

        // REST dataset detail and search.
        foreach (var dataset in new[] { OrdersDataset, vaultDataset })
        {
            var detail = await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets/" + dataset));
            detail.ShouldNotContain(DeniedColumn);
            detail.ShouldNotContain(DeniedDescription);
            MaskingStatesOf(detail).Values.ShouldAllBe(state => state == "Clear" || state == "Masked");
        }

        MaskingStatesOf(await BodyAsync(await client.GetAsync("/api/v1/catalog/datasets/" + vaultDataset))).ShouldBeEmpty();
        var search = await BodyAsync(await client.GetAsync("/api/v1/catalog/search?q=" + DeniedColumn));
        search.ShouldNotContain(DeniedColumn);
        search.ShouldNotContain(DeniedDescription);

        // REST objects (person view).
        var objectsClient = await ClientAsync("S-A-USER", TenantA, "Reader");
        objectsClient.DefaultRequestHeaders.Add("X-Test-Scope", "Autheris.Catalog.Read");
        var objects = await objectsClient.GetAsync("/api/v1/catalog/objects?limit=100");
        objects.StatusCode.ShouldBe(HttpStatusCode.OK);
        var objectsBody = await BodyAsync(objects);
        objectsBody.ShouldContain("vault_a");
        objectsBody.ShouldNotContain(DeniedColumn);
        objectsBody.ShouldNotContain(DeniedDescription);
        objectsBody.ToLowerInvariant().ShouldNotContain("noaccess");

        // GraphQL.
        var graphQl = await PostGraphQlAllAsync(client,
            "query { catalog(first: 10) { tableName columnNames } }",
            "query { catalogObject(domain: \"dom_a\", schema: \"main\", name: \"orders_a\") { columnNames columns { name description } } }",
            "query { catalogObject(domain: \"dom_a\", schema: \"main\", name: \"vault_a\") { columnNames columns { name description } } }");
        graphQl.ShouldNotContain(DeniedColumn);
        graphQl.ShouldNotContain(DeniedDescription);

        // MCP.
        await using var mcp = await McpTestClient.ConnectAsync(client);
        foreach (var dataset in new[] { OrdersDataset, vaultDataset })
        {
            var (_, schema) = await McpTestClient.CallAsync(mcp, "get_table_schema", new { dataset });
            var (_, describe) = await McpTestClient.CallAsync(mcp, "describe_dataset", new { dataset });
            schema.ShouldNotContain(DeniedColumn);
            schema.ShouldNotContain(DeniedDescription);
            describe.ShouldNotContain(DeniedColumn);
            describe.ShouldNotContain(DeniedDescription);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestCatalogObjects_PersonTokenWithSidAndAppId_ReturnsPersonView()
    {
        await SeedVaultTableAsync();
        var client = await ClientAsync("S-A-USER", TenantA, "Reader");
        client.DefaultRequestHeaders.Add("X-Test-AppId", "web-client");
        client.DefaultRequestHeaders.Add("X-Test-Scope", "Autheris.Catalog.Read");

        var response = await client.GetAsync("/api/v1/catalog/objects?limit=100");

        // A token with a user subject and a client id never receives the unfiltered service-principal view.
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await BodyAsync(response);
        body.ShouldContain("vault_a");
        body.ShouldNotContain(DeniedColumn);
        body.ShouldNotContain(DeniedDescription);
    }

    private static readonly TableIdentifier ScopedA = new("dom_a", "main", "scoped_a");

    /// <summary>A table whose column <c>ssn</c> is readable, except for a token that carries the <c>Agent.Read</c> scope (a scope-bound Deny rule).</summary>
    private async Task SeedScopedTableAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        if (await repo.GetTableMetadataAsync(ScopedA) != null)
        {
            return;
        }

        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = ScopedA.TableName, TableName = ScopedA.TableName, SchemaName = ScopedA.Schema, SourceType = "PostgreSql", SourceName = ScopedA.Domain, Description = "Scoped table" },
            Identifier = ScopedA,
            Columns = new List<TableColumn>
            {
                new() { ColumnName = "id", DataType = "integer" },
                new() { ColumnName = "amount", DataType = "integer" },
                new() { ColumnName = "ssn", DataType = "varchar" }
            }
        });
        var meta = await repo.GetTableMetadataAsync(ScopedA);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = meta!.Table.Id,
            TableIdentifier = ScopedA,
            TenantId = new TenantId(TenantA),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-A-USER"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules =
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "ssn", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "ssn", AccessLevel = ColumnAccessLevel.Deny, ApplicableScopes = ["Agent.Read"] }
            ]
        });
    }

    [Fact]
    public async Task Parity_AgentReadScope_ColumnSetEqualAcrossMcpTools()
    {
        var plain = await ClientAsync("S-A-USER", TenantA, "Reader");
        await SeedScopedTableAsync();
        var scoped = await ClientAsync("S-A-USER", TenantA, "Reader");
        scoped.DefaultRequestHeaders.Add("X-Test-Scope", "Agent.Read");
        const string dataset = "dom_a.main.scoped_a";
        const string graphQlQuery = "query { catalogObject(domain: \"dom_a\", schema: \"main\", name: \"scoped_a\") { columnNames } catalog(first: 10) { tableName columnNames } }";

        // Reference: without the scope the column is listed on both channels, so its absence below is caused by the scope.
        await using (var plainMcp = await McpTestClient.ConnectAsync(plain))
        {
            var (_, plainSchema) = await McpTestClient.CallAsync(plainMcp, "get_table_schema", new { dataset });
            SchemaColumnNames(plainSchema).ShouldContain("ssn");
        }

        (await PostGraphQlAsync(plain, graphQlQuery)).ShouldContain("ssn");

        await using var mcp = await McpTestClient.ConnectAsync(scoped);
        var (_, schema) = await McpTestClient.CallAsync(mcp, "get_table_schema", new { dataset });
        var (_, describe) = await McpTestClient.CallAsync(mcp, "describe_dataset", new { dataset });
        var (_, permissions) = await McpTestClient.CallAsync(mcp, "get_my_permissions", new { dataset });

        using var describeDoc = JsonDocument.Parse(describe);
        var describeNames = describeDoc.RootElement.GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()!).ToList();
        using var permissionsDoc = JsonDocument.Parse(permissions);
        var permissionNames = permissionsDoc.RootElement.GetProperty("columns").EnumerateArray().Select(c => c.GetProperty("name").GetString()!).ToList();
        SchemaColumnNames(schema).ShouldBe(describeNames, ignoreOrder: true);
        permissionNames.ShouldBe(describeNames, ignoreOrder: true);
        describeNames.ShouldNotContain("ssn");
        describeNames.ShouldContain("amount");
        (await PostGraphQlAsync(scoped, graphQlQuery)).ShouldNotContain("ssn");
    }

    [Fact]
    public async Task Parity_ConsentlessCaller_NoColumnNamesOnMcpOrGraphQl()
    {
        var client = await ClientAsync("S-B-USER", TenantB, "Reader");
        await using var mcp = await McpTestClient.ConnectAsync(client);

        var (_, schema) = await McpTestClient.CallAsync(mcp, "get_table_schema", new { dataset = "dom_b.main.invoices_b" });
        var (_, permissions) = await McpTestClient.CallAsync(mcp, "get_my_permissions", new { dataset = "dom_b.main.invoices_b" });
        var graphQl = await PostGraphQlAllAsync(client,
            "query { catalog(first: 10) { tableName columnNames } }",
            "query { catalogObject(domain: \"dom_b\", schema: \"main\", name: \"invoices_b\") { columnNames columns { name } } }");

        foreach (var column in new[] { "secret_note", "amount" })
        {
            schema.ShouldNotContain(column);
            permissions.ShouldNotContain(column);
            graphQl.ShouldNotContain(column);
        }
    }

    [Fact]
    public async Task Parity_ColumnCount_ListDatasetsEqualsDescribeDatasetColumns()
    {
        var client = await ClientAsync("S-A-USER", TenantA, "Reader");
        await using var mcp = await McpTestClient.ConnectAsync(client);

        var (_, list) = await McpTestClient.CallAsync(mcp, "list_datasets", new { });
        var (_, describe) = await McpTestClient.CallAsync(mcp, "describe_dataset", new { dataset = OrdersDataset });

        using var describeDoc = JsonDocument.Parse(describe);
        var described = describeDoc.RootElement.GetProperty("columns").GetArrayLength();
        using var listDoc = JsonDocument.Parse(list);
        var datasets = listDoc.RootElement.TryGetProperty("datasets", out var d) ? d : listDoc.RootElement;
        var row = datasets.EnumerateArray().Single(x => x.GetProperty("id").GetString() == OrdersDataset);
        row.GetProperty("columnCount").GetInt32().ShouldBe(described);
        described.ShouldBe(2);
    }

    [Fact]
    public async Task Parity_ExternalCatalogFacetsAndKeysetPaging_MatchListTotalsAndItems()
    {
        var objectsClient = await ClientAsync("S-A-USER", TenantA, "Reader");
        objectsClient.DefaultRequestHeaders.Add("X-Test-Scope", "Autheris.Catalog.Read");

        foreach (var status in new[] { (string?)null, "granted", "none" })
        {
            var suffix = status is null ? string.Empty : $"?accessStatus={status}";
            var facetsResp = await objectsClient.GetAsync($"/api/v1/catalog/objects/facets{suffix}");
            facetsResp.StatusCode.ShouldBe(HttpStatusCode.OK);
            var listResp = await objectsClient.GetAsync($"/api/v1/catalog/objects{(status is null ? "?limit=200" : $"?accessStatus={status}&limit=200")}");
            listResp.StatusCode.ShouldBe(HttpStatusCode.OK);

            using var facetsDoc = JsonDocument.Parse(await BodyAsync(facetsResp));
            using var listDoc = JsonDocument.Parse(await BodyAsync(listResp));

            var facetTotal = facetsDoc.RootElement.GetProperty("totalCount").GetInt32();
            var listTotal = listDoc.RootElement.GetProperty("totalCount").GetInt32();
            facetTotal.ShouldBe(listTotal);

            var summedSchemas = facetsDoc.RootElement.GetProperty("domains").EnumerateArray()
                .Sum(d => d.GetProperty("schemas").EnumerateArray().Sum(s => s.GetProperty("count").GetInt32()));
            summedSchemas.ShouldBe(facetTotal);
        }

        var fullResp = await objectsClient.GetAsync("/api/v1/catalog/objects?limit=200");
        fullResp.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var fullDoc = JsonDocument.Parse(await BodyAsync(fullResp));
        var expectedIds = fullDoc.RootElement.GetProperty("items").EnumerateArray()
            .Select(i => i.GetProperty("objectId").GetString()!)
            .ToList();

        var pagedIds = new List<string>();
        string? cursor = null;
        do
        {
            var url = cursor is null
                ? "/api/v1/catalog/objects?limit=1"
                : $"/api/v1/catalog/objects?limit=1&cursor={Uri.EscapeDataString(cursor)}";
            var pageResp = await objectsClient.GetAsync(url);
            pageResp.StatusCode.ShouldBe(HttpStatusCode.OK);
            using var pageDoc = JsonDocument.Parse(await BodyAsync(pageResp));
            pagedIds.AddRange(pageDoc.RootElement.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("objectId").GetString()!));
            cursor = pageDoc.RootElement.TryGetProperty("nextCursor", out var nextProp) && nextProp.ValueKind == JsonValueKind.String
                ? nextProp.GetString()
                : null;
        }
        while (cursor is not null);

        pagedIds.ShouldBe(expectedIds);
    }
}
