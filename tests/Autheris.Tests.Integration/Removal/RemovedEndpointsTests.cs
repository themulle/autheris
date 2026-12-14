namespace Autheris.Tests.Integration.Removal;

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

[Trait("Category", "Security")]
public sealed class RemovedEndpointsTests : IClassFixture<RemovedEndpointsTests.Fixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public RemovedEndpointsTests(Fixture fixture)
    {
        _factory = fixture.Factory;
    }

    private HttpClient CreateAdminClient()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "ClusterAdmin,GovernanceAdmin");
        return client;
    }

    private HttpClient CreateAnonymousClient()
    {
        return _factory.CreateClient();
    }

    [Theory]
    [InlineData("POST", "/api/v1/flight/sql/info")]
    [InlineData("GET", "/api/v1/flight/sql/tables")]
    [InlineData("POST", "/api/v1/flight/sql/stream")]
    [InlineData("GET", "/getting-started")]
    [InlineData("GET", "/portal/2fa/enroll")]
    [InlineData("POST", "/portal/2fa/enroll")]
    [InlineData("POST", "/portal/2fa/enroll/verify")]
    [InlineData("GET", "/portal/approvals")]
    [InlineData("POST", "/portal/approvals/t-123/step-up")]
    [InlineData("GET", "/api/v1/governance/dp/budget")]
    [InlineData("POST", "/api/v1/governance/dp/budget/reset")]
    [InlineData("POST", "/api/v1/governance/dp/perturb")]
    [InlineData("POST", "/api/schema-registry/publish")]
    [InlineData("POST", "/api/schema-registry/check")]
    [InlineData("GET", "/api/schema-registry/services")]
    [InlineData("GET", "/api/schema-registry/accounts/latest")]
    [InlineData("GET", "/api/schema-registry/accounts/history")]
    [InlineData("GET", "/api/integrations/backstage/catalog-entities")]
    [InlineData("GET", "/api/integrations/backstage/entities/Component/default/sales")]
    [InlineData("GET", "/api/integrations/backstage/catalog-info.yaml")]
    [InlineData("POST", "/api/webhooks/itsm/status-change")]
    [InlineData("POST", "/api/webhooks/servicenow")]
    [InlineData("POST", "/api/webhooks/jira")]
    [InlineData("POST", "/api/webhooks/catalog")]
    [InlineData("POST", "/api/v1/governance/catalog/webhook/purview")]
    [InlineData("POST", "/api/v1/governance/catalog/webhook/collibra")]
    [InlineData("POST", "/api/v1/governance/catalog/webhook/alation")]
    [InlineData("POST", "/api/v1/governance/catalog/webhook/datahub")]
    [InlineData("POST", "/api/webhooks/datahub")]
    [InlineData("GET", "/api/v1/finops/focus")]
    [InlineData("GET", "/api/v1/finops/budget/tenant-default")]
    [InlineData("GET", "/api/v1/profiles")]
    [InlineData("GET", "/api/v1/profiles/profile-1")]
    [InlineData("DELETE", "/api/v1/profiles/profile-1")]
    [InlineData("POST", "/api/v1/profiles/profile-1/assignments/approve")]
    [InlineData("GET", "/odata/v4/$openapi/schemas/finance/dbo/finance_table_1")]
    [InlineData("PUT", "/api/v1/catalog/columns/3f6c4b0e-5a37-4d6b-9d1e-0a1b2c3d4e5f/classifications/PII")]
    [InlineData("DELETE", "/api/v1/catalog/columns/3f6c4b0e-5a37-4d6b-9d1e-0a1b2c3d4e5f/classifications/PII")]
    [InlineData("PUT", "/api/v1/governance/objects/crm.public.orders/columns/email/protection")]
    [InlineData("PUT", "/api/v1/governance/objects/crm.public.orders/protection")]
    [InlineData("GET", "/api/v1/governance/grants")]
    [InlineData("GET", "/api/v1/authz/objects/default.dbo.orders/grants")]
    [InlineData("GET", "/api/v1/consent/grants")]
    [InlineData("GET", "/api/v1/consents/grants")]
    [InlineData("POST", "/api/v1/admin/tenant-registry/tenant-a/resolve-collision")]
    [InlineData("DELETE", "/api/v1/docs/tenants/tenant-a")]
    [InlineData("GET", "/api/v1/usage/tenant")]
    public async Task Removed_routes_return_404_for_admin_and_anonymous(string method, string route)
    {
        using var admin = CreateAdminClient();
        using var anon = CreateAnonymousClient();

        var reqAdmin = new HttpRequestMessage(new HttpMethod(method), route);
        if (method == "POST")
        {
            reqAdmin.Content = JsonContent.Create(new { query = "SELECT 1" });
        }
        var resAdmin = await admin.SendAsync(reqAdmin);
        resAdmin.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"Admin calling {method} {route} should 404");

        var reqAnon = new HttpRequestMessage(new HttpMethod(method), route);
        if (method == "POST")
        {
            reqAnon.Content = JsonContent.Create(new { query = "SELECT 1" });
        }
        var resAnon = await anon.SendAsync(reqAnon);
        resAnon.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"Anonymous calling {method} {route} should 404");
    }

    /// <summary>
    /// The per-domain OData documents are gone. Their paths match no OData route (the unversioned <c>/odata/{domain}/{schema}/{tableName}</c>
    /// twin is removed as well), so every caller gets the bare not-found of an unmatched path: a segment that can never name a table is never a
    /// server error.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/odata/v4/finance/openapi.json")]
    [InlineData("/odata/v4/finance/openapi.yaml")]
    public async Task Removed_odata_domain_documents_are_not_served(string route)
    {
        using var admin = CreateAdminClient();
        using var anon = CreateAnonymousClient();

        using var resAdmin = await admin.GetAsync(route);
        using var resAnon = await anon.GetAsync(route);

        resAdmin.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"Admin calling GET {route}");
        ((int)resAnon.StatusCode).ShouldBeOneOf(401, 403, 404);
    }

    [Fact]
    public async Task Root_returns_no_dev_portal_html()
    {
        using var anon = CreateAnonymousClient();
        var res = await anon.GetAsync("/");
        if (res.IsSuccessStatusCode)
        {
            var content = await res.Content.ReadAsStringAsync();
            content.ShouldNotContain("DevPortal");
            content.ShouldNotContain("Autheris DevPortal");
        }
        else
        {
            res.StatusCode.ShouldBe(HttpStatusCode.NotFound);
        }
    }

    [Fact]
    public void EndpointDataSource_DoesNotContain_RemovedRoutes()
    {
        using var client = _factory.CreateClient();
        var dataSource = _factory.Services.GetRequiredService<EndpointDataSource>();
        var endpoints = dataSource.Endpoints.OfType<RouteEndpoint>().ToList();

        var removedPatterns = new[]
        {
            "/api/v1/flight/sql",
            "/getting-started",
            "/portal/2fa",
            "/portal/approvals",
            "/api/v1/governance/dp",
            "/api/schema-registry",
            "/api/integrations/backstage",
            "/api/webhooks/itsm",
            "/api/webhooks/servicenow",
            "/api/webhooks/jira",
            "/api/webhooks/catalog",
            "/api/v1/governance/catalog/webhook",
            "/api/webhooks/datahub",
            "/api/v1/finops",
            "/api/v1/profiles"
        };

        foreach (var pattern in removedPatterns)
        {
            var match = endpoints.Where(e => (e.RoutePattern.RawText ?? "").Contains(pattern, StringComparison.OrdinalIgnoreCase)).ToList();
            match.ShouldBeEmpty($"Found endpoints matching removed pattern '{pattern}'");
        }
    }

    [Fact]
    public void CatalogSettingsAndAdminVerify_OldRoutes_Gone()
    {
        // Issue #1622: PATCH catalog-settings replaces the tag, discovery and privacy writes; the admin verify route is merged into the consent one.
        using var client = _factory.CreateClient();
        var endpoints = _factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();
        var registered = endpoints
            .SelectMany(e => (e.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? []).Select(m => $"{m} {e.RoutePattern.RawText}"))
            .ToHashSet(StringComparer.Ordinal);

        foreach (var prefix in new[] { "/api/v1/catalog", "/api/catalog" })
        {
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{id}}/tags");
            registered.ShouldNotContain($"POST {prefix}/datasets/{{id}}/tags");
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{id}}/discovery");
            registered.ShouldNotContain($"PUT {prefix}/datasets/{{id}}/privacy");
        }

        registered.ShouldNotContain("POST /api/v1/admin/consent/grant-records:verify");
        registered.ShouldContain("PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings");
        registered.ShouldContain("POST /api/v1/consents/grant-records/verify");
    }

    public sealed class Fixture : IDisposable
    {
        private readonly WebApplicationFactory<Program> _root = new();
        public WebApplicationFactory<Program> Factory { get; }

        public Fixture()
        {
            Factory = _root.WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Development");
                builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
                builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
                builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("Fixture"));
            });
        }

        public void Dispose()
        {
            Factory.Dispose();
            _root.Dispose();
            Npgsql.NpgsqlConnection.ClearAllPools();
        }
    }
}
