namespace Autheris.Tests.Unit.Security;

using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Configuration.Validation;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Services;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ConsentOnlyTokenTests
{
    private static readonly IdentitySubjectResolver Resolver = new();

    private static ClaimsPrincipal DelegatedPrincipal(string scopes)
    {
        var identity = new ClaimsIdentity(
        [
            new Claim("oid", "user-oid-1"),
            new Claim("azp", "portal-client"),
            new Claim("scp", scopes)
        ], "Bearer");
        return new ClaimsPrincipal(identity);
    }

    [Fact]
    public void EntraTokenPolicy_TokenWithOnlyAccessReviewScope_IsMarkedConsentOnly_AndNotReadOnly()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal("data.access.review");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsConsentOnly().ShouldBeTrue();
        principal.IsReadOnly().ShouldBeFalse();
    }

    [Fact]
    public void EntraTokenPolicy_TokenWithAccessReviewAndOtherScope_IsNotMarkedConsentOnly()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal("data.access.review Data.ReadWrite");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsConsentOnly().ShouldBeFalse();
        principal.IsReadOnly().ShouldBeFalse();
    }

    [Theory]
    [InlineData("GET", "/api/v1/consent/inbox")]
    [InlineData("POST", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001/decision")]
    [InlineData("GET", "/api/v1/consent/grants")]
    [InlineData("GET", "/api/v1/catalog/search")]
    [InlineData("GET", "/api/auth/session")]
    public async Task ConsentOnlyToken_PermitsConsentApi_CatalogSearch_AndAuthSession(string method, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeTrue();
    }

    [Theory]
    [InlineData("POST", "/graphql")]
    [InlineData("POST", "/api/v1/sql")]
    [InlineData("POST", "/mcp")]
    [InlineData("GET", "/api/v1/data/default/main/orders")]
    [InlineData("POST", "/api/v1/governance/queries/analyze")]
    public async Task ConsentOnlyToken_RefusesDataEndpoints_With403ConsentOnlyToken(string method, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ConsentOnlyToken);
    }

    [Fact]
    public void StartupValidation_RejectsScopeInBothReadOnlyScopesAndAccessReviewScopes()
    {
        var validator = new GatewayCoreOptionsValidator(new Autheris.Tests.Common.TestHostEnvironment("Production"));
        var options = new GatewayOptions
        {
            Authentication = new AuthenticationOptions
            {
                EntraId = new EntraIdAuthOptions
                {
                    ReadOnlyScopes = ["Agent.Read", "data.access.review"],
                    AccessReviewScopes = ["data.access.review"]
                }
            }
        };

        var result = validator.Validate(null, options);

        result.Failed.ShouldBeTrue();
        result.FailureMessage.ShouldNotBeNull();
        result.FailureMessage.ShouldContain("AccessReviewScopes");
    }
}
