namespace Autheris.Tests.Integration.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The relations of <c>GET /api/v1/catalog/objects/{objectId}</c> and <c>/relations</c> are filtered by the caller's own view: a table of
/// another tenant and a column the caller is denied never show up, and an unknown or hidden id answers like the object detail,
/// over the real pipeline.
/// </summary>
[Trait("Category", "Security")]
public sealed class ExternalCatalogRelationsSecurityIntegrationTests : IClassFixture<ExternalCatalogRelationsSecurityIntegrationTests.HostFixture>
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private const string SharedSource = "shared_src";
    private static readonly TableIdentifier OrdersA = new("dom_a", "main", "orders_a");
    private static readonly TableIdentifier CustomersA = new("dom_a", "main", "customers_a");
    private static readonly TableIdentifier InvoicesB = new("dom_b", "main", "invoices_b");
    private static readonly TableIdentifier SecretA = new("dom_a", "main", "secret_a");

    public sealed class HostFixture : IDisposable
    {
        private readonly SemaphoreSlim _seedLock = new(1, 1);
        private bool _seeded;

        public WebApplicationFactory<Program> Root { get; } = new();

        public WebApplicationFactory<Program> Factory { get; }

        public HostFixture()
        {
            Factory = Root.WithWebHostBuilder(b =>
            {
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                // the fixture sources must be enabled, a source that is not enabled is hidden from every listing (issue #1640)
                b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_a");
                b.UseSetting("Gateway:DataSources:Allowlist:1", "dom_b");
                b.UseSetting("Gateway:DataSources:Allowlist:2", "shared_src");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("CatalogRelationsSecurity"));
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
            });
        }

        public async Task EnsureSeededAsync()
        {
            await _seedLock.WaitAsync();
            try
            {
                if (_seeded)
                {
                    return;
                }

                await SeedAsync(Factory);
                _seeded = true;
            }
            finally
            {
                _seedLock.Release();
            }
        }

        public void Dispose()
        {
            Factory.Dispose();
            Root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
            _seedLock.Dispose();
        }
    }

    private readonly HostFixture _fixture;

    public ExternalCatalogRelationsSecurityIntegrationTests(HostFixture fixture) => _fixture = fixture;

    private static async Task<TableMetadata> RegisterAsync(
        IGovernanceRepository repo, TableIdentifier id, string description, bool hidden, params string[] columns) =>
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table
            {
                Id = Guid.NewGuid(),
                DisplayName = id.TableName,
                TableName = id.TableName,
                SchemaName = id.Schema,
                SourceType = "PostgreSql",
                SourceName = SharedSource,
                Description = description,
                DiscoveryHidden = hidden
            },
            Identifier = id,
            Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "integer" }).ToList()
        });

    private static Task ConsentAsync(IGovernanceRepository repo, TableMetadata table, string sid, string tenant, params ConsentColumnRule[] rules) =>
        repo.CreateConsentAsync(new Consent
        {
            TableId = table.Table.Id,
            TableIdentifier = table.Identifier,
            TenantId = new TenantId(tenant),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(sid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = rules.ToList()
        });

    private static ConsentColumnRule Clear(string column) => new() { ColumnName = column, AccessLevel = ColumnAccessLevel.Clear };

    private static ConsentColumnRule Deny(string column) => new() { ColumnName = column, AccessLevel = ColumnAccessLevel.Deny };

    private static async Task SeedAsync(WebApplicationFactory<Program> factory)
    {
        using var scope = factory.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        var orders = await RegisterAsync(repo, OrdersA, "Orders of tenant A", hidden: false, "id", "customer_id", "invoice_ref");
        var customers = await RegisterAsync(repo, CustomersA, "Customers of tenant A", hidden: false, "id", "segment");
        var invoices = await RegisterAsync(repo, InvoicesB, "Invoices of tenant B", hidden: false, "id", "order_ref");
        var secret = await RegisterAsync(repo, SecretA, "Hidden table of tenant A", hidden: true, "id");
        // The discovery flag lives in the catalog settings overlay and replaces the structural value on every read, so it must be set there.
        (await repo.SetDatasetDiscoveryAsync(SecretA, true, null, null, new Sid("S-A-SEED"))).ShouldNotBeNull();

        await ConsentAsync(repo, orders, "S-A-USER", TenantA, Clear("id"), Clear("customer_id"), Clear("invoice_ref"));
        await ConsentAsync(repo, customers, "S-A-USER", TenantA, Clear("id"), Clear("segment"));
        await ConsentAsync(repo, secret, "S-A-USER", TenantA, Clear("id"));
        await ConsentAsync(repo, invoices, "S-B-USER", TenantB, Clear("id"), Clear("order_ref"));

        // A second tenant-A caller for whom the join column of the customers table is denied.
        await ConsentAsync(repo, orders, "S-A-DENIED", TenantA, Clear("id"), Clear("customer_id"), Clear("invoice_ref"));
        await ConsentAsync(repo, customers, "S-A-DENIED", TenantA, Clear("segment"), Deny("id"));

        var relations = scope.ServiceProvider.GetRequiredService<ITableRelationRepository>();
        await relations.CreateRelationAsync(new TableRelation
        {
            ParentTableId = customers.Table.Id,
            ParentTableIdentifier = CustomersA,
            ChildTableId = orders.Table.Id,
            ChildTableIdentifier = OrdersA,
            RelationName = "customer_orders",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"],
            Cardinality = RelationCardinality.OneToMany
        });
        await relations.CreateRelationAsync(new TableRelation
        {
            ParentTableId = invoices.Table.Id,
            ParentTableIdentifier = InvoicesB,
            ChildTableId = orders.Table.Id,
            ChildTableIdentifier = OrdersA,
            RelationName = "invoice_orders",
            JoinKeysParent = ["id"],
            JoinKeysChild = ["invoice_ref"],
            Cardinality = RelationCardinality.OneToMany
        });
    }

    private async Task<HttpClient> ClientAsync(string sid, string tenant)
    {
        await _fixture.EnsureSeededAsync();
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        client.DefaultRequestHeaders.Add("GraphQL-Preflight", "1");
        return client;
    }

    private static async Task<(string Raw, JsonElement Json)> GetOkAsync(HttpClient client, string url)
    {
        using var response = await client.GetAsync(url);
        var raw = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, raw);
        using var doc = JsonDocument.Parse(raw);
        return (raw, doc.RootElement.Clone());
    }

    private static IEnumerable<string> Targets(JsonElement items) =>
        items.EnumerateArray().Select(static r => r.GetProperty("target").GetProperty("objectId").GetString()!);

    private static string WithoutVolatile(string body) =>
        Regex.Replace(body, "\"(correlationId|traceId|instance)\":\"[^\"]*\"", "\"$1\":\"\"");

    [Fact]
    public async Task Relations_TenantB_CannotSeeTenantATarget_CountsZero()
    {
        var (rawA, detailA) = await GetOkAsync(await ClientAsync("S-A-USER", TenantA), $"/api/v1/catalog/objects/{OrdersA}");
        var (rawPageA, pageA) = await GetOkAsync(await ClientAsync("S-A-USER", TenantA), $"/api/v1/catalog/objects/{OrdersA}/relations");
        var (rawB, detailB) = await GetOkAsync(await ClientAsync("S-B-USER", TenantB), $"/api/v1/catalog/objects/{InvoicesB}");
        var (rawPageB, pageB) = await GetOkAsync(await ClientAsync("S-B-USER", TenantB), $"/api/v1/catalog/objects/{InvoicesB}/relations?direction=incoming");

        // Tenant A sees its own customers table on the other end and never learns of the tenant-B table.
        Targets(detailA.GetProperty("relations").GetProperty("outgoing")).ShouldBe([CustomersA.ToString()]);
        detailA.GetProperty("relations").GetProperty("outgoingCount").GetInt32().ShouldBe(1);
        Targets(pageA.GetProperty("items")).ShouldBe([CustomersA.ToString()]);
        pageA.GetProperty("totalCount").GetInt32().ShouldBe(1);
        rawA.ShouldNotContain("invoices_b");
        rawPageA.ShouldNotContain("invoices_b");

        // Tenant B sees its own table, but nothing of the tenant-A table that references it.
        detailB.GetProperty("objectId").GetString().ShouldBe(InvoicesB.ToString());
        detailB.GetProperty("relations").GetProperty("incomingCount").GetInt32().ShouldBe(0);
        pageB.GetProperty("totalCount").GetInt32().ShouldBe(0);
        pageB.GetProperty("items").GetArrayLength().ShouldBe(0);
        rawB.ShouldNotContain("orders_a");
        rawPageB.ShouldNotContain("orders_a");
        rawPageB.ShouldNotContain("invoice_ref");
    }

    [Fact]
    public async Task Relations_ColumnDenyConsent_RelationAbsent()
    {
        // Reference: with the join column visible the relation is listed, so its absence below is caused by the Deny rule.
        var (_, plain) = await GetOkAsync(await ClientAsync("S-A-USER", TenantA), $"/api/v1/catalog/objects/{OrdersA}/relations");
        Targets(plain.GetProperty("items")).ShouldContain(CustomersA.ToString());

        var denied = await ClientAsync("S-A-DENIED", TenantA);
        var (rawDetail, detail) = await GetOkAsync(denied, $"/api/v1/catalog/objects/{OrdersA}");
        var (rawPage, page) = await GetOkAsync(denied, $"/api/v1/catalog/objects/{OrdersA}/relations");

        detail.GetProperty("columns").GetArrayLength().ShouldBeGreaterThan(0);
        detail.GetProperty("relations").GetProperty("outgoingCount").GetInt32().ShouldBe(0);
        detail.GetProperty("relations").GetProperty("outgoing").GetArrayLength().ShouldBe(0);
        page.GetProperty("totalCount").GetInt32().ShouldBe(0);
        page.GetProperty("items").GetArrayLength().ShouldBe(0);
        rawDetail.ShouldNotContain("customers_a.");
        rawPage.ShouldNotContain("customers_a");
    }

    [Fact]
    public async Task Relations_UnknownAndHiddenId_SameAsObjectDetail()
    {
        await _fixture.EnsureSeededAsync();
        using var reader = await ClientAsync("S-A-USER", TenantA);
        using var foreignTenant = await ClientAsync("S-A-USER", TenantA);

        // The hidden table is real: the consented user reads its detail only through the catalog owner, so a plain reader gets 404.
        var ids = new[]
        {
            new TableIdentifier("dom_a", "main", "no_such_table").ToString(),
            SecretA.ToString(),
            InvoicesB.ToString()
        };

        foreach (var id in ids)
        {
            using var detail = await reader.GetAsync($"/api/v1/catalog/objects/{id}");
            using var relations = await reader.GetAsync($"/api/v1/catalog/objects/{id}/relations");

            var detailBody = await detail.Content.ReadAsStringAsync();
            relations.StatusCode.ShouldBe(detail.StatusCode, id);
            WithoutVolatile(await relations.Content.ReadAsStringAsync()).ShouldBe(WithoutVolatile(detailBody), id);
        }

        // A missing table answers 404, so the equality above is not between two empty successes.
        using var missing = await reader.GetAsync($"/api/v1/catalog/objects/{ids[0]}/relations");
        missing.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        using var foreign = await foreignTenant.GetAsync($"/api/v1/catalog/objects/{InvoicesB}/relations");
        foreign.StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }
}
