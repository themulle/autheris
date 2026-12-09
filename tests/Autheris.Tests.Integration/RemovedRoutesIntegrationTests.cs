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
    [InlineData("GET", "/swagger")]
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

    /// <summary>
    /// The removed dataset write routes sit under the authenticated dataset-detail route (<c>GET /api/v1/catalog/datasets/{*datasetId}</c>), so a
    /// write verb on them is a method mismatch of an authenticated route: an anonymous caller is challenged exactly as for any other unknown
    /// sub-path of a dataset, which reveals neither that the route existed nor that it was removed.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/catalog/datasets/sales.dbo.orders/state")]
    [InlineData("/api/v1/catalog/datasets/sales.dbo.orders/keys")]
    [InlineData("/api/v1/catalog/datasets/sales.dbo.orders/required-filters")]
    public async Task RemovedDatasetWriteRoutes_Anonymous_AreIndistinguishableFromUnknownDatasetSubPaths(string removedPath)
    {
        var client = _factory.CreateClient();
        const string controlPath = "/api/v1/catalog/datasets/sales.dbo.orders/never-existed";

        using var removed = await client.SendAsync(new HttpRequestMessage(HttpMethod.Put, removedPath));
        using var control = await client.SendAsync(new HttpRequestMessage(HttpMethod.Put, controlPath));

        ((int)control.StatusCode).ShouldBeOneOf(401, 403, 404, 405);
        removed.StatusCode.ShouldBe(control.StatusCode, removedPath);
        removed.Headers.WwwAuthenticate.Count.ShouldBe(control.Headers.WwwAuthenticate.Count, removedPath);
    }

    /// <summary>
    /// A removed OData alias answers exactly like an unknown OData path of the same shape: <c>/odata/v4/$swagger</c> sits under the
    /// authenticated flat entity-set route (<c>/odata/v4/{entitySetName}</c>), so an anonymous caller is challenged as for any unknown
    /// name; a two-segment path matches no OData route at all and answers the bare 404 of an unmatched path. The answer must be
    /// indistinguishable from the control path, so it reveals neither that the alias existed nor that it was removed.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/odata/v4/$swagger", "/odata/v4/never-existed")]
    [InlineData("/odata/v4/$openapi/index", "/odata/v4/never-existed/index")]
    public async Task RemovedODataAliases_Anonymous_AreIndistinguishableFromUnknownODataNames(string removedPath, string controlPath)
    {
        var client = _factory.CreateClient();

        using var removed = await client.GetAsync(removedPath);
        using var control = await client.GetAsync(controlPath);

        removed.StatusCode.ShouldBe(control.StatusCode, removedPath);
        removed.StatusCode.ShouldNotBe(HttpStatusCode.OK, removedPath);
        removed.Headers.WwwAuthenticate.Count.ShouldBe(control.Headers.WwwAuthenticate.Count, removedPath);
    }
}
