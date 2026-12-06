namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Hosting;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.Abstractions;
using Autheris.Modules.Dbt;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtHealthEndpointTenantIsolationTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_01_DbtAdmin_GetTableHealth_ForeignDatabase_Returns403_AndDoesNotLeakForeignState()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantATable = new TableIdentifier("tenant-a", "s", "t");
        var tenantBTable = new TableIdentifier("tenant-b", "s", "t");
        await harness.CircuitBreaker.SetTableHealthAsync(tenantATable, DbtModelHealthStatus.Healthy, []);
        await harness.CircuitBreaker.SetTableHealthAsync(
            tenantBTable,
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "t", "secret_col_b", "error", "secret failure details for tenant-b", 42)]);

        // Also register "t" in tenant-a's target map so we verify database=tenant-b is refused with 403 rather than silently swapped.
        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["t"] = tenantATable },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        using var request = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=t&database=tenant-b&schema=s", "tenant-a", "DbtAdmin");
        using var response = await harness.Client.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        body.ShouldNotContain("secret_col_b");
        body.ShouldNotContain("secret failure details for tenant-b");
        body.ShouldNotContain("Quarantined");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_02_DbtAdmin_ResetTableHealth_ForeignDatabase_Returns403_AndPreservesForeignQuarantine()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantATable = new TableIdentifier("tenant-a", "s", "t");
        var tenantBTable = new TableIdentifier("tenant-b", "s", "t");
        await harness.CircuitBreaker.SetTableHealthAsync(
            tenantATable,
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "t", "col_a", "error", "tenant-a failure", 1)]);
        await harness.CircuitBreaker.SetTableHealthAsync(
            tenantBTable,
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "t", "col_b", "error", "tenant-b failure", 7)]);

        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["t"] = tenantATable },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        using var request = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset?table=t&database=tenant-b&schema=s", "tenant-a", "DbtAdmin");
        using var response = await harness.Client.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var tenantBHealth = await harness.CircuitBreaker.GetTableHealthAsync(tenantBTable);
        tenantBHealth.Status.ShouldBe(DbtModelHealthStatus.Quarantined);
        tenantBHealth.ActiveFailures.Count.ShouldBe(1);
        tenantBHealth.ActiveFailures[0].Message.ShouldBe("tenant-b failure");

        var tenantAHealth = await harness.CircuitBreaker.GetTableHealthAsync(tenantATable);
        tenantAHealth.Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_03_DbtAdmin_GetAllHealth_ReturnsOnlyCallerTenantRows()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantATable = new TableIdentifier("tenant-a", "sales", "orders_a");
        var tenantBTable = new TableIdentifier("tenant-b", "sales", "secret_orders_b");
        await harness.CircuitBreaker.SetTableHealthAsync(
            tenantATable,
            DbtModelHealthStatus.Degraded,
            [new DbtTestFailure("unique", "orders_a", "id", "warn", "tenant-a warning", 2)]);
        await harness.CircuitBreaker.SetTableHealthAsync(
            tenantBTable,
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "secret_orders_b", "ssn", "error", "secret_b_failure", 9)]);

        using var request = CreateRequest(HttpMethod.Get, "/modules/dbt/health", "tenant-a", "DbtAdmin");
        using var response = await harness.Client.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        body.ShouldContain("orders_a");
        body.ShouldNotContain("tenant-b");
        body.ShouldNotContain("secret_orders_b");
        body.ShouldNotContain("secret_b_failure");

        using var doc = JsonDocument.Parse(body);
        doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Object);
        var keys = new List<string>();
        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            keys.Add(prop.Name);
        }

        keys.ShouldBe(["tenant-a.sales.orders_a"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_04_DbtAdmin_GetAllHealth_WhenOnlyOtherTenantsExist_ReturnsEmptyObject()
    {
        using var harness = await TestHostHarness.StartAsync();
        await harness.CircuitBreaker.SetTableHealthAsync(
            new TableIdentifier("tenant-b", "sales", "orders_b"),
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "orders_b", "id", "error", "b failure", 3)]);

        using var request = CreateRequest(HttpMethod.Get, "/modules/dbt/health", "tenant-a", "DbtAdmin");
        using var response = await harness.Client.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.ValueKind.ShouldBe(JsonValueKind.Object);
        doc.RootElement.EnumerateObject().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_05_DbtAdmin_OwnTenantQueriesAndReset_SucceedWithoutTouchingOtherTenants()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantAExplicit = new TableIdentifier("tenant-a", "s", "t");
        var tenantADefault = new TableIdentifier("tenant-a", "default", "u");
        var tenantAMapped = new TableIdentifier("tenant-a", "analytics", "mapped_model");
        var tenantBTable = new TableIdentifier("tenant-b", "s", "t");

        await harness.CircuitBreaker.SetTableHealthAsync(tenantAExplicit, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantADefault, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantAMapped, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantBTable, DbtModelHealthStatus.Quarantined, []);

        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["mapped_model"] = tenantAMapped },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        using var getMatchingDb = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=t&database=tenant-a&schema=s", "tenant-a", "DbtAdmin");
        using var resMatchingDb = await harness.Client.SendAsync(getMatchingDb);
        resMatchingDb.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await resMatchingDb.Content.ReadAsStringAsync()).ShouldContain("\"status\":2");

        using var getDefault = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=u", "tenant-a", "DbtAdmin");
        using var resDefault = await harness.Client.SendAsync(getDefault);
        resDefault.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await resDefault.Content.ReadAsStringAsync()).ShouldContain("\"status\":2");

        using var getMapped = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=mapped_model", "tenant-a", "DbtAdmin");
        using var resMapped = await harness.Client.SendAsync(getMapped);
        resMapped.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await resMapped.Content.ReadAsStringAsync()).ShouldContain("\"status\":2");

        using var resetMatchingDb = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset?table=t&database=tenant-a&schema=s", "tenant-a", "DbtAdmin");
        using var resReset = await harness.Client.SendAsync(resetMatchingDb);
        resReset.StatusCode.ShouldBe(HttpStatusCode.NoContent);

        (await harness.CircuitBreaker.GetTableHealthAsync(tenantAExplicit)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantBTable)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_06_DbtAdmin_TargetMapResolvingForeignDomain_Returns403_AndPreservesForeignState()
    {
        using var harness = await TestHostHarness.StartAsync();
        var foreignTable = new TableIdentifier("tenant-b", "sales", "foreign_model");
        await harness.CircuitBreaker.SetTableHealthAsync(
            foreignTable,
            DbtModelHealthStatus.Quarantined,
            [new DbtTestFailure("not_null", "foreign_model", "id", "error", "foreign failure", 5)]);

        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["foreign_model"] = foreignTable },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        using var getReq = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=foreign_model", "tenant-a", "DbtAdmin");
        using var getRes = await harness.Client.SendAsync(getReq);
        getRes.StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        using var resetReq = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset?table=foreign_model", "tenant-a", "DbtAdmin");
        using var resetRes = await harness.Client.SendAsync(resetReq);
        resetRes.StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        (await harness.CircuitBreaker.GetTableHealthAsync(foreignTable)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_07_DbtAdmin_ResetAll_AndNonCanonicalRoles_Return403()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantATable = new TableIdentifier("tenant-a", "s", "t");
        var tenantBTable = new TableIdentifier("tenant-b", "s", "t");
        await harness.CircuitBreaker.SetTableHealthAsync(tenantATable, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantBTable, DbtModelHealthStatus.Quarantined, []);

        using var resetAllAsDbtAdmin = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset", "tenant-a", "DbtAdmin");
        (await harness.Client.SendAsync(resetAllAsDbtAdmin)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        using var getAsConsumer = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=t", "tenant-a", "Consumer");
        (await harness.Client.SendAsync(getAsConsumer)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        using var getAsTenantGovAdmin = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=t", "tenant-a", "GovernanceAdmin");
        (await harness.Client.SendAsync(getAsTenantGovAdmin)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        using var getAsForwardAuthClusterAdmin = CreateRequest(
            HttpMethod.Get,
            "/modules/dbt/health?table=t&database=tenant-b&schema=s",
            "tenant-a",
            "DbtAdmin,ClusterAdmin",
            schemeOverride: ClusterAdminPolicyForTest.ForwardAuthScheme);
        (await harness.Client.SendAsync(getAsForwardAuthClusterAdmin)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        (await harness.CircuitBreaker.GetTableHealthAsync(tenantATable)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantBTable)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_08_GlobalGovernanceAdmin_RetainsCrossTenantAccess_AndResetAll()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantATable = new TableIdentifier("tenant-a", "s", "t");
        var tenantBTable = new TableIdentifier("tenant-b", "s", "t");
        await harness.CircuitBreaker.SetTableHealthAsync(tenantATable, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantBTable, DbtModelHealthStatus.Quarantined, []);

        // Even if tenant-a has "t" mapped in testTargetMap, explicit database=tenant-b must reach tenant-b for global admin.
        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["t"] = tenantATable },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        using var getForeign = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=t&database=tenant-b&schema=s", "tenant-a", "ClusterAdmin");
        using var getForeignRes = await harness.Client.SendAsync(getForeign);
        var getForeignBody = await getForeignRes.Content.ReadAsStringAsync();
        getForeignRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        getForeignBody.ShouldContain("tenant-b");
        getForeignBody.ShouldContain("\"status\":2");

        using var getAll = CreateRequest(HttpMethod.Get, "/modules/dbt/health", "tenant-a", "ClusterAdmin");
        using var getAllRes = await harness.Client.SendAsync(getAll);
        var getAllBody = await getAllRes.Content.ReadAsStringAsync();
        getAllRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        getAllBody.ShouldContain("tenant-a.s.t");
        getAllBody.ShouldContain("tenant-b.s.t");

        using var resetForeign = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset?table=t&database=tenant-b&schema=s", "tenant-a", "ClusterAdmin");
        using var resetForeignRes = await harness.Client.SendAsync(resetForeign);
        resetForeignRes.StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantBTable)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantATable)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);

        using var resetAll = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset", "tenant-a", "ClusterAdmin");
        using var resetAllRes = await harness.Client.SendAsync(resetAll);
        resetAllRes.StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantATable)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1502_09_DbtAdmin_ExplicitSchemaAndListDatabaseQuery_StayWithinCallerTenant()
    {
        using var harness = await TestHostHarness.StartAsync();
        var tenantASales = new TableIdentifier("tenant-a", "sales", "orders");
        var tenantAArchive = new TableIdentifier("tenant-a", "archive", "orders");
        var tenantBArchive = new TableIdentifier("tenant-b", "archive", "orders");
        var tenantBMapped = new TableIdentifier("tenant-b", "analytics", "mapped_b");

        await harness.CircuitBreaker.SetTableHealthAsync(tenantASales, DbtModelHealthStatus.Degraded, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantAArchive, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantBArchive, DbtModelHealthStatus.Quarantined, []);
        await harness.CircuitBreaker.SetTableHealthAsync(tenantBMapped, DbtModelHealthStatus.Quarantined, []);

        harness.TargetMap.Replace(
            new TenantId("tenant-a"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["orders"] = tenantASales },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));
        harness.TargetMap.Replace(
            new TenantId("tenant-b"),
            new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase) { ["mapped_b"] = tenantBMapped },
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase));

        // Explicit schema within own tenant must not collapse to sales or cross into tenant-b.
        using var getArchive = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=orders&schema=archive", "tenant-a", "DbtAdmin");
        using var getArchiveRes = await harness.Client.SendAsync(getArchive);
        var getArchiveBody = await getArchiveRes.Content.ReadAsStringAsync();
        getArchiveRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        getArchiveBody.ShouldContain("\"schema\":\"archive\"");
        getArchiveBody.ShouldContain("\"status\":2");

        // List with ?database=tenant-b (without table) still returns only tenant-a rows.
        using var getList = CreateRequest(HttpMethod.Get, "/modules/dbt/health?database=tenant-b", "tenant-a", "DbtAdmin");
        using var getListRes = await harness.Client.SendAsync(getList);
        var getListBody = await getListRes.Content.ReadAsStringAsync();
        getListRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        getListBody.ShouldContain("tenant-a.sales.orders");
        getListBody.ShouldContain("tenant-a.archive.orders");
        getListBody.ShouldNotContain("tenant-b");

        // Dotted unmapped table name returns 400 BadRequest rather than leaking or throwing 500.
        using var getDotted = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=tenant-b.archive.missing_table", "tenant-a", "DbtAdmin");
        using var getDottedRes = await harness.Client.SendAsync(getDotted);
        getDottedRes.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        // Global admin targeting database=tenant-b without schema resolves tenant-b's mapped schema.
        using var getGlobalMappedB = CreateRequest(HttpMethod.Get, "/modules/dbt/health?table=mapped_b&database=tenant-b", "tenant-a", "ClusterAdmin");
        using var getGlobalMappedBRes = await harness.Client.SendAsync(getGlobalMappedB);
        var getGlobalMappedBBody = await getGlobalMappedBRes.Content.ReadAsStringAsync();
        getGlobalMappedBRes.StatusCode.ShouldBe(HttpStatusCode.OK);
        getGlobalMappedBBody.ShouldContain("\"domain\":\"tenant-b\"");
        getGlobalMappedBBody.ShouldContain("\"schema\":\"analytics\"");
        getGlobalMappedBBody.ShouldContain("\"status\":2");

        // Resetting tenant-a.archive.orders leaves tenant-a.sales.orders and tenant-b.archive.orders untouched.
        using var resetArchive = CreateRequest(HttpMethod.Post, "/modules/dbt/health/reset?table=orders&database=tenant-a&schema=archive", "tenant-a", "DbtAdmin");
        (await harness.Client.SendAsync(resetArchive)).StatusCode.ShouldBe(HttpStatusCode.NoContent);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantAArchive)).Status.ShouldBe(DbtModelHealthStatus.Healthy);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantASales)).Status.ShouldBe(DbtModelHealthStatus.Degraded);
        (await harness.CircuitBreaker.GetTableHealthAsync(tenantBArchive)).Status.ShouldBe(DbtModelHealthStatus.Quarantined);
    }

    private static HttpRequestMessage CreateRequest(
        HttpMethod method,
        string pathAndQuery,
        string tenant,
        string roles,
        string? schemeOverride = null)
    {
        var req = new HttpRequestMessage(method, pathAndQuery);
        req.Headers.Add(HeaderAuthHandler.TenantHeader, tenant);
        req.Headers.Add(HeaderAuthHandler.RolesHeader, roles);
        if (!string.IsNullOrWhiteSpace(schemeOverride))
        {
            req.Headers.Add(HeaderAuthHandler.SchemeHeader, schemeOverride);
        }

        return req;
    }

    private static class ClusterAdminPolicyForTest
    {
        public const string ForwardAuthScheme = "ForwardAuth";
    }

    private sealed class TestHostHarness : IDisposable
    {
        private readonly IHost _host;

        private TestHostHarness(IHost host, DbtHealthCircuitBreaker circuitBreaker, DbtTestTargetMap targetMap)
        {
            _host = host;
            CircuitBreaker = circuitBreaker;
            TargetMap = targetMap;
            Client = host.GetTestClient();
        }

        public DbtHealthCircuitBreaker CircuitBreaker { get; }
        public DbtTestTargetMap TargetMap { get; }
        public HttpClient Client { get; }

        public static async Task<TestHostHarness> StartAsync()
        {
            var targetMap = new DbtTestTargetMap();
            var circuitBreaker = new DbtHealthCircuitBreaker(targetMap);

            var host = await new HostBuilder()
                .ConfigureWebHost(web => web
                    .UseTestServer()
                    .ConfigureServices(services =>
                    {
                        services.AddRouting();
                        services.AddLogging();
                        services.AddAuthentication(HeaderAuthHandler.DefaultScheme)
                            .AddScheme<AuthenticationSchemeOptions, HeaderAuthHandler>(HeaderAuthHandler.DefaultScheme, _ => { });
                        services.AddAuthorization();
                        services.AddSingleton<IModuleRequestContext, ModuleRequestContext>();
                        services.AddSingleton<IDbtTestTargetMap>(targetMap);
                        services.AddSingleton<IDbtHealthCircuitBreaker>(circuitBreaker);
                        services.AddSingleton<IDbtMetadataIngestionService, StubMetadataIngestionService>();
                        services.AddSingleton<IDbtExposurePublisher, StubExposurePublisher>();
                        services.AddSingleton<IDbtContractValidator, StubContractValidator>();
                        services.AddSingleton<IDbtSemanticManifestIngestionService, StubSemanticManifestIngestionService>();
                        services.AddSingleton<ISemanticCatalogService, StubSemanticCatalogService>();
                        services.AddSingleton(SemanticTenancy.FromOptions(null));
                    })
                    .Configure(app =>
                    {
                        app.UseRouting();
                        app.UseAuthentication();
                        app.UseAuthorization();
                        app.UseEndpoints(endpoints =>
                            new DbtModule().MapEndpoints(new ModuleEndpointRegistrar(endpoints, "dbt")));
                    }))
                .StartAsync();

            return new TestHostHarness(host, circuitBreaker, targetMap);
        }

        public void Dispose()
        {
            Client.Dispose();
            _host.Dispose();
        }
    }

    private sealed class HeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string DefaultScheme = "TestAuth";
        public const string TenantHeader = "X-Test-Tenant";
        public const string RolesHeader = "X-Test-Roles";
        public const string SchemeHeader = "X-Test-Auth-Scheme";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue(RolesHeader, out var rolesRaw) || string.IsNullOrWhiteSpace(rolesRaw))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            var authType = Request.Headers.TryGetValue(SchemeHeader, out var schemeRaw) && !string.IsNullOrWhiteSpace(schemeRaw)
                ? schemeRaw.ToString()
                : DefaultScheme;

            var claims = new List<Claim>
            {
                new(ClaimTypes.PrimarySid, "S-1-5-21-TEST-USER"),
                new(ClaimTypes.Name, "dbt-test-user")
            };

            if (Request.Headers.TryGetValue(TenantHeader, out var tenantRaw) && !string.IsNullOrWhiteSpace(tenantRaw))
            {
                claims.Add(new Claim("tenant_id", tenantRaw.ToString()));
            }

            foreach (var role in rolesRaw.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                claims.Add(new Claim(ClaimTypes.Role, role));
            }

            var identity = new ClaimsIdentity(claims, authType);
            var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), DefaultScheme);
            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }

    private sealed class StubMetadataIngestionService : IDbtMetadataIngestionService
    {
        public Task<DbtSyncResult> IngestManifestStreamAsync(Stream manifestStream, DbtGovernanceImportCaller caller, bool dryRun = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtGovernanceSyncResult> IngestGovernanceStreamAsync(Stream governanceStream, DbtGovernanceImportCaller caller, bool dryRun = false, bool replace = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> ApproveProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<DbtMetadataProposal> RejectProposalAsync(Guid proposalId, string reviewedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetadataProposal>> GetPendingProposalsAsync(TableIdentifier? table = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubExposurePublisher : IDbtExposurePublisher
    {
        public Task<string> GenerateExposuresYamlAsync(CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubContractValidator : IDbtContractValidator
    {
        public Task<DbtContractValidationResult> ValidateContractsStreamAsync(Stream manifestStream, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubSemanticManifestIngestionService : IDbtSemanticManifestIngestionService
    {
        public Task<DbtSemanticManifest> ParseAndIngestAsync(string manifestJson, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class StubSemanticCatalogService : ISemanticCatalogService
    {
        public Task RegisterManifestAsync(DbtSemanticManifest manifest, TenantId tenantId, string? importedBy = null, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtMetric>> ListMetricsAsync(string? modelOrDataset, TenantId tenantId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<DbtMetric?> GetMetricAsync(string metricName, TenantId tenantId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DbtSemanticModel>> ListSemanticModelsAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<DbtSemanticModel?> GetSemanticModelAsync(string modelName, TenantId tenantId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<string> GetManifestVersionAsync(TenantId tenantId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
