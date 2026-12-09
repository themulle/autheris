namespace Autheris.Tests.Integration;

using System.Net;
using System.Threading.Tasks;
using Autheris.Tests.Common.Hosting;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

/// <summary>
/// API-7: an invalid tenant claim is a 403, not a 500 from the authentication pipeline, and the raw claim value is not
/// echoed in the response.
/// </summary>
public sealed class InvalidTenantClaimIntegrationTests : IClassFixture<InvalidTenantClaimIntegrationTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public InvalidTenantClaimIntegrationTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("InvalidTenantClaimIntegrationTests"));
        }
    }

    [Fact]
    public async Task InvalidTenantClaim_Returns403_WithoutEchoingTheValue()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", "S-1-5-21-TENANT-TEST");
        client.DefaultRequestHeaders.Add("X-Test-Roles", "GovernanceAdmin");
        client.DefaultRequestHeaders.Add("X-Test-Tenant", "evil<script>tenant");

        var response = await client.GetAsync("/api/v1/governance/sunsetting/rules");
        var body = await response.Content.ReadAsStringAsync();

        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        body.ShouldNotContain("evil");
    }
}
