namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Net;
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

/// <summary>Issue #94 (SEC-94-05): the keys travel through the authenticated PATCH route; the service decides the capability.</summary>
public sealed class CatalogKeysEndpointAuthIntegrationTests : IClassFixture<CatalogKeysEndpointAuthIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public CatalogKeysEndpointAuthIntegrationTests(HostFixture factory)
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
                ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("CatalogKeysEndpointAuthIntegrationTests"),
            });
        }
    }

    private HttpClient CreateClient(string? roles)
    {
        var client = _factory.CreateClient();
        if (roles != null)
        {
            client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-KEYS");
            client.DefaultRequestHeaders.Add("X-Test-Roles", roles);
            client.DefaultRequestHeaders.Add("X-Test-Tenant", "tenant-default");
        }

        return client;
    }

    private static Task<HttpResponseMessage> PatchKeysAsync(HttpClient client, string dataset) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Patch, $"/api/v1/catalog/datasets/{dataset}/catalog-settings")
        {
            Content = JsonContent.Create(new { keys = new { primaryKey = new[] { "id" } } })
        });

    [Fact]
    public async Task Anonymous_Returns401()
    {
        var response = await PatchKeysAsync(CreateClient(null), "sales.dbo.orders");

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task NonAdmin_Returns404_LikeAnUnknownDataset()
    {
        // The route admits any authenticated caller; the service answers a dataset the caller cannot manage exactly like an unknown one.
        var response = await PatchKeysAsync(CreateClient("DataConsumer"), "sales.dbo.orders");

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Admin_UnknownDataset_Returns404()
    {
        var response = await PatchKeysAsync(CreateClient("GovernanceAdmin"), "sales.dbo.nothere");

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task RemovedKeysPut_IsNotMapped()
    {
        var response = await CreateClient("GovernanceAdmin").PutAsJsonAsync("/api/v1/catalog/datasets/sales.dbo.orders/keys", new { primaryKey = new[] { "id" } });

        response.StatusCode.ShouldBeOneOf(HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed);
    }
}
