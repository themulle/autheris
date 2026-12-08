namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Autheris.Api.Endpoints;
using Autheris.Tests.Architecture;
using Autheris.Tests.Common.Hosting;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;
using Autheris.Tests.Integration.Governance;

[Trait("Category", "Security")]
public sealed class IngressExemptionTests : IClassFixture<IngressExemptionTests.HostFixture>
{
    private readonly WebApplicationFactory<Program> _factory;

    public IngressExemptionTests(HostFixture factory)
    {
        _factory = factory;
    }

    public sealed class HostFixture : IntegrationHost
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            builder.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            builder.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("IngressExemptionTests"));
            // The reviewed route exemptions include the MCP discovery stubs, which are mapped only while MCP is enabled.
            builder.UseSetting("Gateway:Mcp:Enabled", "true");
        }
    }

    [Fact]
    public void Exemption_list_contains_only_existing_routes()
    {
        var exemptions = IngressExemptions.RouteKeys();
        using var client = _factory.CreateClient();
        var endpoints = _factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();
        endpoints.ShouldNotBeEmpty();

        var staleExemptions = exemptions
            .Where(x => !endpoints.Any(e => e.Metadata.GetMetadata<IngressTransportMetadata>() is null && IngressExemptions.Matches(x, e.RoutePattern.RawText ?? string.Empty)))
            .ToList();

        staleExemptions.ShouldBeEmpty("Exemptions must reference only existing unstamped routes:\n" + string.Join("\n", staleExemptions));
    }
}
