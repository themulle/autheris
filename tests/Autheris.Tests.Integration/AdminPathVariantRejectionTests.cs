namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;

/// <summary>
/// SEC-281-6-C5: the ingress deny rule is defense in depth only; the application must reject unauthenticated and non-admin
/// callers on every path variant of the admin API (case, trailing slash, encoded slash, double slash). There is no fallback
/// route that could answer 2xx for these paths.
/// </summary>
public sealed class AdminPathVariantRejectionTests : IClassFixture<AdminPathVariantRejectionTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public AdminPathVariantRejectionTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost<HostFixture>
    {
        protected override void ConfigureHostConfiguration(IConfigurationBuilder config)
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Gateway:Authentication:EnableTestAuthHandler"] = "true",
                // The routes are mapped only while app-scoped trusted documents are enabled; without this every path would 404 vacuously.
                ["Gateway:GraphQL:AppScopedTrustedDocuments:Enabled"] = "true",
                ["Gateway:GraphQL:PersistedQueriesOnly"] = "true",
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("AdminPathVariantRejectionTests"),
            });
        }
    }

    private HttpClient CreateClient(string? roles, string? scope = null)
    {
        var client = _factory.CreateClient();
        if (roles is not null)
        {
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-caller");
            client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
            client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-default");
            if (scope is not null)
            {
                client.DefaultRequestHeaders.Add("X-Test-Scope", scope);
            }
        }

        return client;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admin_CanonicalPath_Anonymous401_NonAdmin403_ClusterAdminIsMapped()
    {
        using var anonymous = CreateClient(null);
        using var nonAdmin = CreateClient("User");
        using var admin = CreateClient("ClusterAdmin", "trusted-documents:write");

        using var anonymousResponse = await anonymous.GetAsync("/api/v1/admin/trusted-documents/app-1");
        using var nonAdminResponse = await nonAdmin.GetAsync("/api/v1/admin/trusted-documents/app-1");
        ((int)anonymousResponse.StatusCode).ShouldBe(401);
        ((int)nonAdminResponse.StatusCode).ShouldBe(403);

        // Positive control: seed the app so GET cannot answer 404 for a missing app; 200/200 proves the routes are mapped.
        var body = new { hashes = new[] { new string('a', 64) }, allowedOrigins = new[] { "https://shop.example.com" } };
        using var put = await admin.PutAsJsonAsync("/api/v1/admin/trusted-documents/app-1/1.0", body);
        ((int)put.StatusCode).ShouldBe(200);
        using var get = await admin.GetAsync("/api/v1/admin/trusted-documents/app-1");
        ((int)get.StatusCode).ShouldBe(200);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/admin/trusted-documents")]
    [InlineData("/API/V1/ADMIN/trusted-documents")]
    [InlineData("/api/v1/admin/trusted-documents/")]
    [InlineData("/api/v1%2Fadmin/trusted-documents")]
    [InlineData("/api/v1//admin/trusted-documents")]
    [InlineData("/api/admin/trusted-documents")]
    [InlineData("/API/ADMIN/trusted-documents")]
    public async Task Admin_PathVariants_AnonymousAndNonAdmin_NeverSucceed(string path)
    {
        using var anonymous = _factory.CreateClient();
        using var nonAdmin = _factory.CreateClient();
        nonAdmin.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-user");
        nonAdmin.DefaultRequestHeaders.Add("X-Test-Roles", "User");
        nonAdmin.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-default");

        foreach (var client in new[] { anonymous, nonAdmin })
        {
            foreach (var method in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete })
            {
                using var request = new HttpRequestMessage(method, path);
                using var response = await client.SendAsync(request);

                new[] { 401, 403, 404, 405 }.ShouldContain((int)response.StatusCode, $"{method} {path} must never succeed");
            }
        }
    }
}
