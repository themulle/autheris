using System.Security.Claims;
using Autheris.Api.Middleware;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>The consent-only token allow list is exact for the grant list: one safe-read path, nothing around it.</summary>
[Trait("Category", "Security")]
public sealed class ReadOnlyTokenMiddlewareTests
{
    private static async Task<(bool Passed, int Status)> InvokeAsync(string method, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        return (passed, ctx.Response.StatusCode);
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("HEAD")]
    [InlineData("OPTIONS")]
    public async Task Consent_only_token_may_GET_api_v1_grants(string method)
    {
        var (passed, _) = await InvokeAsync(method, "/api/v1/grants");

        passed.ShouldBeTrue();
    }

    [Theory]
    [InlineData("POST", "/api/v1/grants")]
    [InlineData("PUT", "/api/v1/grants")]
    [InlineData("DELETE", "/api/v1/grants")]
    [InlineData("GET", "/api/v1/grants/")]
    [InlineData("GET", "/api/v1/grants/extra")]
    [InlineData("GET", "/api/v1/grants/00000000-0000-0000-0000-000000000001")]
    [InlineData("GET", "/api/v1/grantsx")]
    public async Task Consent_only_token_cannot_POST_or_use_trailing_slash_or_subpath_of_grants(string method, string path)
    {
        var (passed, status) = await InvokeAsync(method, path);

        passed.ShouldBeFalse();
        status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task Consent_only_token_cannot_reach_grants_through_a_forwarded_unsafe_method()
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = "GET";
        ctx.Request.Path = "/api/v1/grants";
        ctx.Request.Headers["X-Original-Method"] = "POST";

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
    }
}
