namespace Autheris.Tests.Unit.Api;

using System.Linq;
using System.Text.RegularExpressions;
using Autheris.Api.Endpoints;
using Microsoft.AspNetCore.Authorization;
using Shouldly;
using Xunit;

public sealed class McpWellKnownStubTests
{
    [Fact]
    [Trait("Category", "Security")]
    public void Stub_Anonymous404_OnlyForTwoNames_OtherWellKnownUnaffected()
    {
        // SEC-1626-16
        var map = EndpointMapTestKit.Create();
        McpEndpoints.MapWellKnownDiscoveryStubs(map);

        var stub = map.Endpoints.ShouldHaveSingleItem();
        stub.Metadata.GetMetadata<IAllowAnonymous>().ShouldNotBeNull();

        var reference = stub.RoutePattern.ParameterPolicies["doc"].Single();
        reference.Content.ShouldNotBeNull().ShouldStartWith("regex(");
        var pattern = reference.Content!["regex(".Length..^1];
        var regex = new Regex(pattern, RegexOptions.None);

        regex.IsMatch("oauth-authorization-server").ShouldBeTrue();
        regex.IsMatch("openid-configuration").ShouldBeTrue();
        foreach (var other in new[] { "oauth-protected-resource", "jwks.json", "oauth-authorization-server2", "Oauth-Authorization-Server-x" })
        {
            regex.IsMatch(other).ShouldBeFalse(other);
        }
    }
}
