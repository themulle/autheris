namespace Autheris.Tests.Integration.Governance;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The unified grant list over the real pipeline (authentication, authorization policies, DI, governance database): what a caller sees
/// is decided by the verified request, an object the caller cannot see is one indistinguishable 404, a cursor is bound to its caller, and
/// every call, denials included, leaves an audit record.
/// </summary>
[Trait("Category", "Security")]
public sealed class GrantListIntegrationTests : IClassFixture<GrantListIntegrationTests.HostFixture>
{
    private const string TenantA = "tenant-a";
    private const string TenantB = "tenant-b";
    private const string Alice = "S-1-5-21-GRANTS-ALICE";
    private const string Bob = "S-1-5-21-GRANTS-BOB";
    private const string Owner = "S-1-5-21-GRANTS-OWNER";
    private static readonly TableIdentifier OrdersA = new("dom_a", "main", "orders_a");
    private static readonly TableIdentifier SecondA = new("dom_a", "main", "second_a");
    private static readonly TableIdentifier InvoicesB = new("dom_b", "main", "invoices_b");

    private static readonly SemaphoreSlim SeedLock = new(1, 1);
    private readonly HostFixture _fixture;

    public GrantListIntegrationTests(HostFixture fixture) => _fixture = fixture;

    public sealed class HostFixture : IDisposable
    {
        private readonly WebApplicationFactory<Program> _root = new();

        public HostFixture()
        {
            Factory = _root.WithWebHostBuilder(b =>
            {
                b.UseEnvironment("Development");
                b.UseSetting("Gateway:DataSources:Allowlist:0", "dom_a");
                b.UseSetting("Gateway:DataSources:Allowlist:1", "dom_b");
                b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "1000");
                b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("GrantListIntegrationTests"));
                b.ConfigureAppConfiguration((_, cfg) => cfg.AddInMemoryCollection(new Dictionary<string, string?> { ["Gateway:Tenancy:DefaultTenantId"] = null }));
                b.ConfigureServices(services =>
                {
                    services.AddSingleton<IContainerOwnership>(new FixedOwnership(OrdersA, new Sid(Owner)));
                });
            });
        }

        public WebApplicationFactory<Program> Factory { get; }

        public bool Seeded { get; set; }

        public void Dispose()
        {
            Factory.Dispose();
            _root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }

    /// <summary>Owner of exactly one table; every other table has no owner.</summary>
    private sealed class FixedOwnership(TableIdentifier table, Sid owner) : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier t, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>(t.Equals(table) ? [new ContainerOwnerEntry { AdSid = owner }] : []);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier t, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(t.Equals(table) && approverSid.Equals(owner));
    }

    private async Task SeedAsync()
    {
        await SeedLock.WaitAsync();
        try
        {
            if (_fixture.Seeded)
            {
                return;
            }

            using var scope = _fixture.Factory.Services.CreateScope();
            var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
            foreach (var (id, tenant) in new[] { (OrdersA, TenantA), (SecondA, TenantA), (InvoicesB, TenantB) })
            {
                await repo.UpsertTableMetadataAsync(new TableMetadata
                {
                    Table = new Table { Id = Guid.NewGuid(), DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceType = "PostgreSql", SourceName = id.Domain },
                    Identifier = id,
                    OwnerTenantId = tenant,
                    Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
                });
            }

            await ConsentAsync(repo, OrdersA, Alice, TenantA);
            await ConsentAsync(repo, OrdersA, Bob, TenantA);
            // Catalog visibility follows consents and owner-group membership, not the ownership stub of this fixture: the owner holds a
            // grant on both tables of their tenant so that both are visible to them and only the ownership view differs.
            await ConsentAsync(repo, OrdersA, Owner, TenantA);
            await ConsentAsync(repo, SecondA, Owner, TenantA);
            await ConsentAsync(repo, InvoicesB, "S-1-5-21-GRANTS-B", TenantB);
            _fixture.Seeded = true;
        }
        finally
        {
            SeedLock.Release();
        }
    }

    private static async Task ConsentAsync(IGovernanceRepository repo, TableIdentifier id, string sid, string tenant)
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
            ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }]
        });
    }

    private async Task<HttpClient> ClientAsync(string sid, string tenant, string roles)
    {
        await SeedAsync();
        var client = _fixture.Factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", sid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
        client.DefaultRequestHeaders.Add("X-Test-Tenant", tenant);
        return client;
    }

    private static async Task<(HttpStatusCode Status, string Body)> GetAsync(HttpClient client, string path)
    {
        using var response = await client.GetAsync(path);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static string WithoutRequestIdentity(string problemJson)
    {
        using var doc = JsonDocument.Parse(problemJson);
        return string.Join("|", doc.RootElement.EnumerateObject()
            .Where(p => p.Name is not ("instance" or "correlationId" or "traceId"))
            .Select(p => p.Name + "=" + p.Value));
    }

    private static List<string> GranteeIds(string body)
    {
        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("items").EnumerateArray()
            .Select(static i => i.GetProperty("granteeRef").GetProperty("id").GetString()!)
            .ToList();
    }

    [Fact]
    public async Task Self_never_sees_other_principals_grants_with_foreign_granteeRef_id()
    {
        using var alice = await ClientAsync(Alice, TenantA, "Reader");

        var own = await GetAsync(alice, "/api/v1/grants");
        own.Status.ShouldBe(HttpStatusCode.OK);
        GranteeIds(own.Body).ShouldAllBe(id => id == Alice);
        own.Body.ShouldNotContain(Bob);

        var foreign = await GetAsync(alice, "/api/v1/grants?granteeRef.id=" + Bob);
        foreign.Status.ShouldBe(HttpStatusCode.Forbidden);
        foreign.Body.ShouldNotContain(Bob);
    }

    [Fact]
    public async Task TenantB_objectId_returns_404_identical_to_missing_for_tenantA_caller()
    {
        using var alice = await ClientAsync(Alice, TenantA, "Reader");

        var foreign = await GetAsync(alice, "/api/v1/grants?objectId=" + InvoicesB);
        var missing = await GetAsync(alice, "/api/v1/grants?objectId=dom_a.main.does_not_exist");

        foreign.Status.ShouldBe(HttpStatusCode.NotFound);
        missing.Status.ShouldBe(foreign.Status);
        WithoutRequestIdentity(missing.Body).ShouldBe(WithoutRequestIdentity(foreign.Body));
        foreign.Body.ShouldNotContain("invoices_b");
    }

    [Fact]
    public async Task Owner_of_table_A_gets_404_for_table_B()
    {
        using var owner = await ClientAsync(Owner, TenantA, "Reader");

        var owned = await GetAsync(owner, "/api/v1/grants?objectId=" + OrdersA);
        var other = await GetAsync(owner, "/api/v1/grants?objectId=" + SecondA);
        var foreign = await GetAsync(owner, "/api/v1/grants?objectId=" + InvoicesB);

        // Positive control: on the owned table the owner view lists other principals' grants.
        owned.Status.ShouldBe(HttpStatusCode.OK);
        GranteeIds(owned.Body).ShouldContain(Alice);
        GranteeIds(owned.Body).ShouldContain(Bob);

        // Ownership of one table never widens the answer for another visible table: the owner resolves to the
        // self view there and sees only their own grants.
        other.Status.ShouldBe(HttpStatusCode.OK);
        GranteeIds(other.Body).ShouldAllBe(id => id == Owner);
        foreign.Status.ShouldBe(HttpStatusCode.NotFound);
        foreign.Body.ShouldNotContain(Alice);
        foreign.Body.ShouldNotContain(Bob);
    }

    [Fact]
    public async Task Cross_tenant_header_denied_for_non_clusteradmin()
    {
        using var alice = await ClientAsync(Alice, TenantA, "GovernanceAdmin");

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/grants");
        request.Headers.Add("X-Tenant-ID", TenantB);
        using var response = await alice.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await response.Content.ReadAsStringAsync()).ShouldNotContain("S-1-5-21-GRANTS-B");
    }

    [Fact]
    public async Task Cursor_replay_across_callers_returns_400()
    {
        using var admin = await ClientAsync("S-1-5-21-GRANTS-ADMIN", TenantA, "GovernanceAdmin");
        using var otherAdmin = await ClientAsync("S-1-5-21-GRANTS-ADMIN2", TenantA, "GovernanceAdmin");

        var first = await GetAsync(admin, "/api/v1/grants?limit=1");
        first.Status.ShouldBe(HttpStatusCode.OK);
        using var doc = JsonDocument.Parse(first.Body);
        var cursor = doc.RootElement.GetProperty("nextCursor").GetString();
        cursor.ShouldNotBeNullOrWhiteSpace();

        (await GetAsync(admin, "/api/v1/grants?limit=1&cursor=" + Uri.EscapeDataString(cursor!))).Status.ShouldBe(HttpStatusCode.OK);
        (await GetAsync(otherAdmin, "/api/v1/grants?limit=1&cursor=" + Uri.EscapeDataString(cursor!))).Status.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("/api/v1/governance/grants")]
    [InlineData("/api/v1/authz/objects/dom_a.main.orders_a/grants")]
    [InlineData("/api/v1/consent/grants")]
    [InlineData("/api/v1/consents/grants")]
    public async Task Removed_routes_return_404(string path)
    {
        using var admin = await ClientAsync("S-1-5-21-GRANTS-ADMIN", TenantA, "ClusterAdmin,GovernanceAdmin");

        (await GetAsync(admin, path)).Status.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AuthzGrantsList_audit_row_written_on_403_and_404()
    {
        using var alice = await ClientAsync(Alice, TenantA, "Reader");

        (await GetAsync(alice, "/api/v1/grants?granteeRef.id=" + Bob)).Status.ShouldBe(HttpStatusCode.Forbidden);
        (await GetAsync(alice, "/api/v1/grants?objectId=" + InvoicesB)).Status.ShouldBe(HttpStatusCode.NotFound);

        using var scope = _fixture.Factory.Services.CreateScope();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditLogRepository>();
        var page = await audit.QueryAuditLogPageAsync(new AuditLogPageQuery(new TenantId(TenantA), Actor: new Sid(Alice), PageSize: 100));

        var rows = page.Items.Where(e => e.TargetTable.Contains("/api/v1/grants", StringComparison.Ordinal)).ToList();
        rows.ShouldContain(e => e.Decision == "DENY" && e.EventType == AuditEventTypes.AuthzEndpointDenied);
        rows.ShouldContain(e => e.Decision == "DENY" && e.EventType == AuditEventTypes.AuthzGrantsList);

        // The record names the call, never a grantee or an object of the request.
        rows.ShouldAllBe(e => !e.DetailsJson.Contains(Bob, StringComparison.Ordinal) && !e.DetailsJson.Contains("invoices_b", StringComparison.Ordinal));
    }
}
