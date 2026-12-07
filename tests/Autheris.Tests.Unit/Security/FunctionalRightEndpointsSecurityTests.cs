namespace Autheris.Tests.Unit.Security;

using System;
using System.Linq;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class FunctionalRightEndpointsSecurityTests
{
    [Fact]
    public void TenantAdmin_CannotReachOtherTenant_ViaHeader()
    {
        // SEC-1625-02: no tenant in the route any more; a foreign header of a non-ClusterAdmin never reaches a handler
        var endpoints = TenantOverrideTestSupport.MapRoutes(app => app.MapFunctionalRightEndpoints());
        endpoints.ShouldNotBeEmpty();
        foreach (var endpoint in endpoints)
        {
            endpoint.RoutePattern.RawText.ShouldBe("/api/v1/governance/rights/{realmId}/");
            TenantOverrideTestSupport.ParameterNames(endpoint).ShouldNotContain("tenantId");
        }

        var sp = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(new Microsoft.Extensions.DependencyInjection.ServiceCollection());
        var ctx = TenantOverrideTestSupport.Context(sp, "GovernanceAdmin", "tenant-a", header: "tenant-b");
        Should.Throw<CrossTenantHeaderException>(() => SecurityContextFactory.CreateFromHttpContext(ctx));
    }
}
