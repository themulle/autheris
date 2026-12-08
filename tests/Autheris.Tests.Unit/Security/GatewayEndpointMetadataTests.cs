namespace Autheris.Tests.Unit.Security;

using Autheris.Api.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GatewayEndpointMetadataTests
{
    [Theory]
    [InlineData("/api/v1/auth/login", true)]
    [InlineData("/API/V1/AUTH/LOGIN", true)]
    [InlineData("/api/auth/login", false)]
    [InlineData("/api/v1/auth/login/", false)]
    [InlineData("/api/v1/auth/login/extra", false)]
    [InlineData("/api/v1/auth/logout", false)]
    [InlineData("/api/v1/auth", false)]
    [InlineData("/api/v1/me/session", false)]
    [InlineData("/api/v1/auth/loginx", false)]
    public void IsCsrfLoginExempt_OnlyExactV1LoginPath(string path, bool expected)
    {
        // SEC-1624-03
        var context = new DefaultHttpContext();
        context.Request.Path = path;

        GatewayEndpointMetadata.IsCsrfLoginExempt(context).ShouldBe(expected);
    }
}
