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
        endpoints.ShouldNotBeEmpty();
        foreach (var endpoint in endpoints)
        {
            endpoint.RoutePattern.RawText.ShouldBe("/api/v1/governance/rights/{realmId}/");
        }

        var sp = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(new Microsoft.Extensions.DependencyInjection.ServiceCollection());
        Should.Throw<CrossTenantHeaderException>(() => SecurityContextFactory.CreateFromHttpContext(ctx));
    }
}
