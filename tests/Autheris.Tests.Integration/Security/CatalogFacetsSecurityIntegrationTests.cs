namespace Autheris.Tests.Integration.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class CatalogFacetsSecurityIntegrationTests : IClassFixture<CatalogFacetsSecurityIntegrationTests.HostFixture>
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private const string TenantOrigin = "tenant-origin";
    private static readonly TableIdentifier HiddenBase = new("dom_hidden_base", "ledger", "entries_hidden");
    private static readonly TableIdentifier OrdersA = new("dom_a", "main", "orders_facets");
    private static readonly TableIdentifier InvoicesB = new("dom_b", "main", "invoices_facets");

    private readonly HostFixture _fixture;

    public CatalogFacetsSecurityIntegrationTests(HostFixture fixture) => _fixture = fixture;

    [Fact]
    public async Task Facets_Anonymous_Is401()
    {
        var response = await _fixture.Factory.CreateClient().GetAsync("/api/v1/catalog/objects/facets");
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Facets_ReadOnlyToken_Allowed()
    {
        await SeedAsync();
        var client = Client("S-FACET-A", TenantA, "Autheris.Catalog.Read ReadOnlyTest");

        var blockedWrite = await client.PostAsync("/api/v1/governance/consents/bundle", new StringContent("{}"));
        blockedWrite.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await blockedWrite.Content.ReadAsStringAsync()).ShouldContain("READ_ONLY_TOKEN");

        var response = await client.GetAsync("/api/v1/catalog/objects/facets");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Facets_ForeignTenantObjectsNeverCounted()
    {
        await SeedAsync();
        var client = Client("S-FACET-A", TenantA);

        var response = await client.GetAsync("/api/v1/catalog/objects/facets");
        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var body = await response.Content.ReadAsStringAsync();
        body.ShouldNotContain("dom_b");

        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("totalCount").GetInt32().ShouldBe(1);
        var domainNames = doc.RootElement.GetProperty("domains").EnumerateArray().Select(d => d.GetProperty("domain").GetString()!).ToList();
        domainNames.ShouldBe(["dom_a"]);
    }

    [Fact]
    public async Task Facets_RouteNotShadowedByObjectId()
    {
        await SeedAsync();
        var client = Client("S-FACET-A", TenantA);

        var facetsResponse = await client.GetAsync("/api/v1/catalog/objects/facets");
        facetsResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        using (var doc = JsonDocument.Parse(await facetsResponse.Content.ReadAsStringAsync()))
        {
            doc.RootElement.TryGetProperty("domains", out _).ShouldBeTrue();
        }

        var detailResponse = await client.GetAsync($"/api/v1/catalog/objects/{OrdersA}");
        detailResponse.StatusCode.ShouldBe(HttpStatusCode.OK);
        using (var doc = JsonDocument.Parse(await detailResponse.Content.ReadAsStringAsync()))
        {
            doc.RootElement.GetProperty("objectId").GetString().ShouldBe(OrdersA.ToString());
        }
    }

    [Fact]
    public async Task Facets_ViewOverDiscoveryHiddenBase_DoesNotBucketOrFilterBaseDomain()
    {
        await SeedOriginViewAsync();
        var client = Client("S-FACET-O", TenantOrigin);

        var facets = await client.GetAsync("/api/v1/catalog/objects/facets");
        facets.StatusCode.ShouldBe(HttpStatusCode.OK);
        var facetsBody = await facets.Content.ReadAsStringAsync();
        facetsBody.ShouldNotContain(HiddenBase.Domain);
        using (var doc = JsonDocument.Parse(facetsBody))
        {
            doc.RootElement.GetProperty("totalCount").GetInt32().ShouldBe(1);
        }

        var filtered = await client.GetAsync($"/api/v1/catalog/objects?domain={HiddenBase.Domain}&limit=100");
        filtered.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var filteredDoc = JsonDocument.Parse(await filtered.Content.ReadAsStringAsync());
        filteredDoc.RootElement.GetProperty("items").GetArrayLength().ShouldBe(0);

        var listed = await client.GetAsync("/api/v1/catalog/objects?limit=100");
        listed.StatusCode.ShouldBe(HttpStatusCode.OK);
        var listedBody = await listed.Content.ReadAsStringAsync();
        listedBody.ShouldContain("origin_view");
        listedBody.ShouldNotContain(HiddenBase.Domain);
        listedBody.ShouldNotContain(HiddenBase.TableName);
    }

    [Fact]
    public async Task Facets_RateLimited()
    {
        var client = _fixture.RateLimitedFactory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-FACET-LIMIT");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", TenantA);
        client.DefaultRequestHeaders.Add("X-Test-Scope", "Autheris.Catalog.Read");

        var statuses = new List<HttpStatusCode>();
        HttpResponseMessage? throttled = null;
        for (var i = 0; i < 6; i++)
        {
            var resp = await client.GetAsync("/api/v1/catalog/objects/facets");
            statuses.Add(resp.StatusCode);
            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                throttled = resp;
                break;
            }
        }

        throttled.ShouldNotBeNull($"Expected 429 TooManyRequests within burst, saw: {string.Join(",", statuses)}");
        throttled!.Headers.RetryAfter.ShouldNotBeNull();
    }

    private async Task SeedOriginViewAsync()
    {
        if (_fixture.OriginSeeded)
        {
            return;
        }

        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var products = scope.ServiceProvider.GetRequiredService<IDataProductRepository>();
        var tenant = new TenantId(TenantOrigin);
        var owner = new Sid("S-FACET-OWNER");
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table
            {
                Id = Guid.NewGuid(),
                DisplayName = HiddenBase.TableName,
                TableName = HiddenBase.TableName,
                SchemaName = HiddenBase.Schema,
                SourceType = "PostgreSql",
                SourceName = HiddenBase.Domain,
                DiscoveryHidden = true
            },
            Identifier = HiddenBase,
            OwnerTenantId = TenantOrigin,
            Columns = new List<TableColumn> { new() { ColumnName = "id", DataType = "integer" } }
        });

        // The dataset catalog overlay is authoritative for discovery visibility, so hide the base through it.
        (await repo.SetDatasetDiscoveryAsync(HiddenBase, true, null, null, owner)).ShouldNotBeNull();

        var definition = $"SELECT id FROM {HiddenBase}";
        var product = new DataProduct(
            Id: Guid.NewGuid(),
            Tenant: tenant,
            Schema: "reports",
            Name: "origin_view",
            Kind: DataProductKind.View,
            Definition: definition,
            DefinitionHash: ProductDefinitions.Hash(definition),
            BaseObjects: [HiddenBase],
            Columns: [],
            CreatedBy: owner,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "View over a restricted base",
            OwnerGroupSid: owner,
            Visibility: CatalogVisibilityMode.Open);
        var now = DateTimeOffset.UtcNow;

        // The consent makes the discovery-hidden flag the only reason the base stays invisible to the caller.
        var baseStored = await repo.GetTableMetadataAsync(HiddenBase);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = baseStored!.Table.Id,
            TableIdentifier = HiddenBase,
            TenantId = tenant,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-FACET-O"),
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });

        await products.CreateProductAsync(
            product,
            new DataProductVersion(product.Id, 1, product.DefinitionHash, product.Definition, owner, product.Authority, now));
        await scope.ServiceProvider.GetRequiredService<IProductCatalogStore>().PersistAsync(product, now);
        var meta = ProductCatalogProjector.Project(product, now, now);
        var stored = await repo.GetTableMetadataAsync(meta.Identifier);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = stored!.Table.Id,
            TableIdentifier = meta.Identifier,
            TenantId = tenant,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-FACET-O"),
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });
        _fixture.OriginSeeded = true;
    }

    private async Task SeedAsync()
    {
        if (_fixture.Seeded)
        {
            return;
        }

        using var scope = _fixture.Factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = OrdersA.TableName, TableName = OrdersA.TableName, SchemaName = OrdersA.Schema, SourceType = "PostgreSql", SourceName = OrdersA.Domain },
            Identifier = OrdersA,
            Columns = new List<TableColumn> { new() { ColumnName = "id", DataType = "integer" } }
        });
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = InvoicesB.TableName, TableName = InvoicesB.TableName, SchemaName = InvoicesB.Schema, SourceType = "PostgreSql", SourceName = InvoicesB.Domain },
            Identifier = InvoicesB,
            Columns = new List<TableColumn> { new() { ColumnName = "id", DataType = "integer" } }
        });
        var metaA = await repo.GetTableMetadataAsync(OrdersA);
        var metaB = await repo.GetTableMetadataAsync(InvoicesB);
        await repo.CreateConsentAsync(new Consent
        {
            TableId = metaA!.Table.Id,
            TableIdentifier = OrdersA,
            TenantId = new TenantId(TenantA),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-FACET-A"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });
        await repo.CreateConsentAsync(new Consent
        {
            TableId = metaB!.Table.Id,
            TableIdentifier = InvoicesB,
            TenantId = new TenantId(TenantB),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid("S-FACET-B"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });
        _fixture.Seeded = true;
    }

    private HttpClient Client(string sid, string tenant, string? scopes = "Autheris.Catalog.Read")
    {
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        if (scopes is not null)
        {
            client.DefaultRequestHeaders.Add("X-Test-Scope", scopes);
        }

        return client;
    }

    public sealed class HostFixture : IDisposable
    {
        public WebApplicationFactory<Program> Root { get; } = new();
        public WebApplicationFactory<Program> Factory { get; }
        public WebApplicationFactory<Program> RateLimitedFactory { get; }
        public bool Seeded { get; set; }
        public bool OriginSeeded { get; set; }

        public HostFixture()
        {
            Factory = Root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                // the fixture sources must be enabled, a source that is not enabled is hidden from every listing (issue #1640)
                b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_a");
                b.UseSetting("Gateway:DataSources:Allowlist:1", "dom_b");
                b.UseSetting("Gateway:DataSources:Allowlist:2", "dom_hidden_base");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("CatalogFacetsSecurity"));
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
                b.ConfigureServices(services => services.AddTransient<IClaimsTransformation, ReadOnlyTestClaimsTransformation>());
            });

            RateLimitedFactory = Root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                // the fixture sources must be enabled, a source that is not enabled is hidden from every listing (issue #1640)
                b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_a");
                b.UseSetting("Gateway:DataSources:Allowlist:1", "dom_b");
                b.UseSetting("Gateway:DataSources:Allowlist:2", "dom_hidden_base");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                b.UseSetting("Gateway:Catalog:Discovery:RequestsPerMinute", "1");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("CatalogFacetsRateLimit"));
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
            });
        }

        public void Dispose()
        {
            RateLimitedFactory.Dispose();
            Factory.Dispose();
            Root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }

    private sealed class ReadOnlyTestClaimsTransformation(
        IIdentityPipeline pipeline,
        IHttpContextAccessor? httpContextAccessor = null) : IClaimsTransformation
    {
        private readonly EnterpriseClaimsTransformation _inner = new(pipeline, httpContextAccessor);

        public async Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
        {
            var transformed = await _inner.TransformAsync(principal).ConfigureAwait(false);
            if (transformed.HasScope("ReadOnlyTest") && transformed.Identity is ClaimsIdentity identity)
            {
                TokenAccessScope.MarkReadOnly(identity);
            }

            return transformed;
        }
    }
}
