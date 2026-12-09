namespace Autheris.Tests.Integration.Removal;

using System;
using System.Collections.Generic;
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

/// <summary>
/// The routes that moved under <c>/api/v1</c>: the old paths answer exactly like an unknown path (404, no redirect, no challenge, no detail),
/// for anonymous, authenticated and administrator callers and for CORS preflight; the new routes are mapped and the callable ones are not 404.
/// </summary>
[Trait("Category", "Security")]
public sealed class ApiNamespaceMoveTests : IClassFixture<ApiNamespaceMoveTests.Fixture>
{
    private const string ControlPath = "/api/v1/zzz-unknown";

    private readonly WebApplicationFactory<Program> _factory;

    public ApiNamespaceMoveTests(Fixture fixture)
    {
        _factory = fixture.Factory;
    }

    private static readonly (string Method, string Old, string New)[] Moves =
    [
        ("GET", "/api/governance/principals", "/api/v1/governance/principals"),
        ("POST", "/api/governance/classification/classify-table", "/api/v1/governance/classification/classify-table"),
        ("GET", "/api/governance/classification/proposals/00000000-0000-0000-0000-000000000001", "/api/v1/governance/classification/proposals/{proposalId:guid}"),
        ("POST", "/api/governance/classification/proposals/00000000-0000-0000-0000-000000000001/decision", "/api/v1/governance/classification/proposals/{proposalId:guid}/decision"),
        ("GET", "/api/governance/classification/config-hash", "/api/v1/governance/classification/config-hash"),
        ("POST", "/api/governance/catalog/ingest-openapi", "/api/v1/governance/catalog/ingest-openapi"),
        ("POST", "/api/governance/plans", "/api/v1/governance/plans"),
        ("GET", "/api/governance/plans/plan-1", "/api/v1/governance/plans/{planId}"),
        ("POST", "/api/governance/plans/plan-1/confirm", "/api/v1/governance/plans/{planId}/confirm"),
        ("POST", "/api/governance/plans/plan-1/apply", "/api/v1/governance/plans/{planId}/apply"),
        ("POST", "/api/governance/hitl/tickets/ticket-1/decision", "/api/v1/governance/hitl/tickets/{ticketId}/decision"),
        ("GET", "/api/governance/system/metrics", "/api/v1/governance/system/metrics"),
        ("GET", "/api/governance/system/health", "/api/v1/governance/system/health"),
        ("GET", "/api/governance/system/resource-groups", "/api/v1/governance/system/resource-groups"),
        ("GET", "/api/governance/sunsetting/rules", "/api/v1/governance/sunsetting/rules"),
        ("POST", "/api/governance/sunsetting/rules", "/api/v1/governance/sunsetting/rules"),
        ("POST", "/api/governance/sunsetting/evaluate", "/api/v1/governance/sunsetting/evaluate"),
        ("GET", "/api/governance/eu-ai-act/article-10-certificate", "/api/v1/governance/eu-ai-act/article-10-certificate"),
        ("GET", "/api/governance/gdpr/export-pdf", "/api/v1/governance/gdpr/export-pdf"),
        ("GET", "/api/auth/login", "/api/v1/auth/login"),
        ("POST", "/api/auth/login", "/api/v1/auth/login"),
        ("POST", "/api/auth/logout", "/api/v1/auth/logout"),
        ("GET", "/api/auth/session", "/api/v1/me/session"),
        ("POST", "/api/admin/tokens/revoke", "/api/v1/admin/tokens/revoke"),
        ("POST", "/api/admin/tenant-registry/tenant-a/resolve-collision", "/api/v1/admin/tenant-registry/{tenantId}/resolve-collision"),
        ("GET", "/api/admin/trusted-documents/", "/api/v1/admin/trusted-documents/"),
        ("GET", "/api/admin/trusted-documents/app-1", "/api/v1/admin/trusted-documents/{appId}"),
        ("PUT", "/api/admin/trusted-documents/app-1/1.0", "/api/v1/admin/trusted-documents/{appId}/{version}"),
        ("DELETE", "/api/admin/trusted-documents/app-1/1.0", "/api/v1/admin/trusted-documents/{appId}/{version}"),
        ("POST", "/api/webhooks/openmetadata", "/api/v1/webhooks/openmetadata"),
        ("POST", "/api/webhooks/dbt-cloud", "/api/v1/webhooks/dbt-cloud"),
        ("GET", "/api/dev/info", "/api/v1/dev/info"),
        ("GET", "/api/dev/personas", "/api/v1/dev/personas"),
        ("GET", "/api/dev/login/owner", "/api/v1/dev/login/{persona}"),
        ("GET", "/api/v1/consent/events", "/api/v1/consents/events"),
        ("GET", "/api/v1/consent/grant-records/keys", "/api/v1/consents/grant-records/keys"),
        ("GET", "/api/v1/consent/grant-records/proof", "/api/v1/consents/grant-records/proof"),
        ("GET", "/api/v1/consent/grant-records/1", "/api/v1/consents/grant-records/{seq:long}"),
        ("GET", "/api/v1/consent/grants/00000000-0000-0000-0000-000000000001", "/api/v1/consents/grants/{id:guid}"),
        ("GET", "/api/v1/consent/requests", "/api/v1/consents/requests"),
        ("GET", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001", "/api/v1/consents/requests/{id:guid}"),
        ("POST", "/api/v1/consent/catalog-grants/00000000-0000-0000-0000-000000000001/revoke", "/api/v1/consents/catalog-grants/{id:guid}/revoke"),
        ("POST", "/api/v1/consent/grant-records/verify", "/api/v1/consents/grant-records/verify"),
        ("POST", "/api/v1/consent/grants/00000000-0000-0000-0000-000000000001/renew", "/api/v1/consents/grants/{id:guid}/renew"),
        ("POST", "/api/v1/consent/grants/00000000-0000-0000-0000-000000000001/revoke", "/api/v1/consents/grants/{id:guid}/revoke"),
        ("POST", "/api/v1/consent/profile-assignments/00000000-0000-0000-0000-000000000001/revoke", "/api/v1/consents/profile-assignments/{id:guid}/revoke"),
        ("POST", "/api/v1/consent/requests", "/api/v1/consents/requests"),
        ("POST", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001/decision", "/api/v1/consents/requests/{id:guid}/decision"),
        ("POST", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001/withdraw", "/api/v1/consents/requests/{id:guid}/withdraw"),
        ("POST", "/api/v1/consent/self-grants", "/api/v1/consents/self-grants"),
        ("POST", "/api/v1/governance/consents/apply", "/api/v1/governance/consent-manifests/apply"),
        ("GET", "/api/v1/governance/consents/proposals/00000000-0000-0000-0000-000000000001", "/api/v1/governance/consent-manifests/proposals/{id:guid}"),
        ("POST", "/api/v1/governance/consents/proposals/00000000-0000-0000-0000-000000000001/decision", "/api/v1/governance/consent-manifests/proposals/{id:guid}/decision"),
        ("POST", "/api/v1/governance/consents/bundle", "/api/v1/consents/bundle"),
        ("GET", "/api/v1/usage/me", "/api/v1/me/usage"),
        ("POST", "/api/v1/governance/2fa/enroll", "/api/v1/me/2fa/enroll"),
        ("POST", "/api/v1/governance/2fa/verify-enrollment", "/api/v1/me/2fa/verify-enrollment"),
    ];

    /// <summary>New routes that answer a business outcome other than 404 for a plain call; the rest are proven mapped through the endpoint data source.</summary>
    private static readonly HashSet<string> CallableNewRoutes = new(StringComparer.Ordinal)
    {
        "GET /api/v1/governance/principals",
        "GET /api/v1/governance/system/metrics",
        "GET /api/v1/governance/system/health",
        "GET /api/v1/governance/system/resource-groups",
        "GET /api/v1/governance/classification/config-hash",
        "GET /api/v1/auth/login",
        "POST /api/v1/auth/login",
        "GET /api/v1/me/session",
        "GET /api/v1/dev/info",
        "GET /api/v1/dev/personas",
    };

    public static IEnumerable<object[]> OldRoutes() => Moves.Select(m => new object[] { m.Method, m.Old });

    public static IEnumerable<object[]> NewRoutes() => Moves.Select(m => new object[] { m.Method, m.New });

    private HttpClient CreateClient(string? roles)
    {
        var client = _factory.CreateClient();
        if (roles is not null)
        {
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-ADMIN");
            client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
            client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-default");
        }

        return client;
    }

    private static HttpRequestMessage Request(string method, string path)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (method is "POST" or "PUT")
        {
            request.Content = JsonContent.Create(new { });
        }

        return request;
    }

    private sealed record Observed(HttpStatusCode Status, bool HasLocation, bool HasChallenge, string ContentType, string Body);

    private static async Task<Observed> ObserveAsync(HttpClient client, string method, string path)
    {
        using var response = await client.SendAsync(Request(method, path));
        var body = await response.Content.ReadAsStringAsync();
        return new Observed(
            response.StatusCode,
            response.Headers.Location is not null,
            response.Headers.WwwAuthenticate.Count > 0,
            response.Content.Headers.ContentType?.MediaType ?? string.Empty,
            body.Replace(path, "{path}", StringComparison.Ordinal));
    }

    private async Task AssertOldPathIs404Async(HttpClient client, string method, string path)
    {
        var observed = await ObserveAsync(client, method, path);
        var control = await ObserveAsync(client, method, ControlPath);

        observed.Status.ShouldBe(HttpStatusCode.NotFound, $"{method} {path}");
        observed.HasLocation.ShouldBeFalse($"{method} {path} must not redirect");
        observed.HasChallenge.ShouldBeFalse($"{method} {path} must not challenge");
        control.Status.ShouldBe(HttpStatusCode.NotFound, "the unknown control path must answer 404");
        observed.ContentType.ShouldBe(control.ContentType, $"{method} {path}");
        observed.Body.ShouldBe(control.Body.Replace(ControlPath, "{path}", StringComparison.Ordinal), $"{method} {path} must carry no detail beyond the control");
    }

    [Theory]
    [MemberData(nameof(OldRoutes))]
    public async Task OldPath_Returns404_Anonymous(string method, string path)
    {
        // SEC-1624-11
        using var client = CreateClient(roles: null);

        await AssertOldPathIs404Async(client, method, path);
    }

    [Theory]
    [MemberData(nameof(OldRoutes))]
    public async Task OldPath_Returns404_Authenticated(string method, string path)
    {
        // SEC-1624-11
        using var tenantAdmin = CreateClient("TenantAdmin");
        using var admin = CreateClient("ClusterAdmin,GovernanceAdmin");

        await AssertOldPathIs404Async(tenantAdmin, method, path);
        await AssertOldPathIs404Async(admin, method, path);
    }

    [Theory]
    [MemberData(nameof(OldRoutes))]
    public async Task OldPath_MatchesUnknownControl_IncludingPreflight(string method, string path)
    {
        // SEC-1624-11: CORS preflight on a retired path grants nothing the unknown control path does not grant.
        using var client = CreateClient(roles: null);

        async Task<(HttpStatusCode Status, string[] CorsHeaders)> PreflightAsync(string target)
        {
            using var request = new HttpRequestMessage(HttpMethod.Options, target);
            request.Headers.Add("Origin", "https://app.example");
            request.Headers.Add("Access-Control-Request-Method", method);
            using var response = await client.SendAsync(request);
            var cors = response.Headers.Concat(response.Content.Headers)
                .Where(h => h.Key.StartsWith("Access-Control-", StringComparison.OrdinalIgnoreCase))
                .Select(h => h.Key + "=" + string.Join(',', h.Value))
                .OrderBy(h => h, StringComparer.Ordinal)
                .ToArray();
            return (response.StatusCode, cors);
        }

        var old = await PreflightAsync(path);
        var control = await PreflightAsync(ControlPath);

        old.Status.ShouldBe(control.Status, $"OPTIONS {path}");
        old.CorsHeaders.ShouldBe(control.CorsHeaders, $"OPTIONS {path}");

        using var head = new HttpRequestMessage(HttpMethod.Head, path);
        using var headResponse = await client.SendAsync(head);
        headResponse.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"HEAD {path}");
    }

    [Theory]
    [MemberData(nameof(NewRoutes))]
    public async Task NewPath_IsNot404(string method, string pattern)
    {
        // The route is mapped under its exact new template; plain calls of the callable ones answer something other than 404.
        var dataSource = _factory.Services.GetRequiredService<EndpointDataSource>();
        var mapped = dataSource.Endpoints.OfType<RouteEndpoint>().Any(e =>
            string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal)
            && (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(method, StringComparer.OrdinalIgnoreCase) ?? true));
        mapped.ShouldBeTrue($"{method} {pattern} is not mapped");

        if (!CallableNewRoutes.Contains($"{method} {pattern}"))
        {
            return;
        }

        using var admin = CreateClient("ClusterAdmin,GovernanceAdmin");
        using var response = await admin.SendAsync(Request(method, pattern));

        response.StatusCode.ShouldNotBe(HttpStatusCode.NotFound, $"{method} {pattern}");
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
                builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("ApiNamespaceMove"));
                // The trusted-document administration routes exist only while the feature is enabled.
                builder.UseSetting("Gateway:GraphQL:AppScopedTrustedDocuments:Enabled", "true");
                builder.UseSetting("Gateway:GraphQL:PersistedQueriesOnly", "true");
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
