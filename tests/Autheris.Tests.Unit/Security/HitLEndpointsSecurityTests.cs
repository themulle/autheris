namespace Autheris.Tests.Unit.Security;

using System;
using System.Linq;
using System.Reflection;
using Autheris.Api.Endpoints;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class HitLEndpointsSecurityTests
{
    [Fact]
    public void LegacyTenantIdQuery_IsNotHonoured()
    {
        // The tenant dimension no longer exists: no HitL endpoint handler takes a tenant id from the request.
        var parameters = typeof(HitLEndpoints)
            .GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly)
            .SelectMany(method => method.GetParameters())
            .Select(parameter => parameter.Name ?? string.Empty);

        parameters.ShouldNotContain(name => name.Contains("tenant", StringComparison.OrdinalIgnoreCase));
    }
}
