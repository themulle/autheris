namespace Autheris.Tests.Integration;

using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Autheris.Tests.Common.Hosting;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

/// <summary>Issue #1570: removed duplicate routes answer 404 to anonymous callers and never leak an auth challenge.</summary>
public sealed class RemovedRoutesIntegrationTests : IClassFixture<RemovedRoutesIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public RemovedRoutesIntegrationTests(HostFixture factory)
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
                ["Gateway:GovernanceDb:ConnectionString"] = GovernanceTestDatabase.Create("RemovedRoutesIntegrationTests"),
            });
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("POST", "/api/governance/datasources")]
    [InlineData("PUT", "/api/catalog/datasets/sales.dbo.orders/keys")]
    [InlineData("PUT", "/api/catalog/datasets/sales.dbo.orders/required-filters")]
    [InlineData("PUT", "/api/catalog/datasets/sales.dbo.orders/tags")]
    [InlineData("POST", "/api/governance/consents/apply")]
    [InlineData("GET", "/odata/v4/$swagger")]
    [InlineData("GET", "/swagger")]
    [InlineData("GET", "/odata/v4/$openapi/index")]
    [InlineData("GET", "/api/v1/governance/virtual-filters/sync/status")]
    [InlineData("POST", "/api/webhooks/config-sync")]
    [InlineData("GET", "/api/v1/catalog/domains")]
    [InlineData("POST", "/api/v1/admin/consent/requests:reroute")]
    [InlineData("POST", "/api/v1/admin/consent/grant-records:verify")]
    public async Task RemovedRoutes_Return404_Unauthenticated_NoAuthChallengeLeak(string method, string path)
    {
        var client = _factory.CreateClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);

        using var response = await client.SendAsync(request);

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound, $"{method} {path}");
        response.Headers.Contains("WWW-Authenticate").ShouldBeFalse($"{method} {path}");
    }
}
