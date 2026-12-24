namespace Autheris.Tests.Unit.Security;

using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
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
public sealed class AppOnlyClientIdsTests
{
    private static readonly IdentitySubjectResolver Resolver = new();

    private static ClaimsPrincipal AppPrincipal(string clientId, params string[] roles)
    {
        var claims = new System.Collections.Generic.List<Claim>
        {
            new("oid", "sp-oid-1"),
            new("azp", clientId),
            new("idtyp", "app")
        };
        foreach (var role in roles)
        {
            claims.Add(new Claim("roles", role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
    }

    [Fact]
    public void AppOnlyTokensDeny_ListedClient_IsAcceptedAsReadOnly()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["observer-client", "other-client"],
            AppOnlyTokens = AppOnlyTokenAccess.Deny,
            AppOnlyClientIds = ["observer-client"]
        };
        var principal = AppPrincipal("observer-client", "Autheris.Consent.Read", "Autheris.Consent.Observe");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsReadOnly().ShouldBeTrue();
        principal.IsConsentOnly().ShouldBeTrue();
    }

    [Theory]
    [InlineData("GET", "/api/v1/consents/events", true)]
    [InlineData("GET", "/api/v1/consents/requests", true)]
    [InlineData("GET", "/api/v1/grants", true)]
    [InlineData("POST", "/api/v1/sql", false)]
    [InlineData("POST", "/graphql", false)]
    [InlineData("POST", "/mcp", false)]
    [InlineData("GET", "/api/v1/catalog/objects", false)]
    public async Task AppOnlyTokensDeny_ListedClient_PermitsConsentReads_AndRefusesDataEndpointsWith403ConsentOnlyToken(
        string method,
        string path,
        bool expectedAllowed)
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["observer-client"],
            AppOnlyTokens = AppOnlyTokenAccess.Deny,
            AppOnlyClientIds = ["observer-client"]
        };
        var principal = AppPrincipal("observer-client", "Autheris.Consent.Read", "Autheris.Consent.Observe");
        EntraTokenPolicy.Apply(principal, options, Resolver).ShouldBeNull();

        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var ctx = new DefaultHttpContext { User = principal, Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBe(expectedAllowed);
        if (!expectedAllowed)
        {
            ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
            ctx.Response.Body.Position = 0;
            using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
            doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ConsentOnlyToken);
        }
    }

    [Fact]
    public void AppOnlyTokensDeny_UnlistedAllowedClient_IsRejected()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["observer-client", "other-client"],
            AppOnlyTokens = AppOnlyTokenAccess.Deny,
            AppOnlyClientIds = ["observer-client"]
        };
        var principal = AppPrincipal("other-client", "Autheris.Consent.Read");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldNotBeNull();
        error.ShouldContain("App-only tokens are not accepted");
    }

    [Fact]
    public async Task AppOnlyTokensDeny_ListedClient_CannotWrite_ReadOnlyMiddlewareReturns403()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["observer-client"],
            AppOnlyTokens = AppOnlyTokenAccess.Deny,
            AppOnlyClientIds = ["observer-client"]
        };
        var principal = AppPrincipal("observer-client", "Autheris.Consent.Read", "Autheris.Consent.Observe");
        EntraTokenPolicy.Apply(principal, options, Resolver).ShouldBeNull();

        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var ctx = new DefaultHttpContext { User = principal, Response = { Body = new MemoryStream() } };
        ctx.Request.Method = "POST";
        ctx.Request.Path = "/api/v1/consents/requests/00000000-0000-0000-0000-000000000001/decision";

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ReadOnlyToken);
    }

    [Fact]
    public void AppOnlyTokensDeny_ListedClientWithoutRole_IsStillRejected()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["observer-client"],
            AppOnlyTokens = AppOnlyTokenAccess.Deny,
            AppOnlyClientIds = ["observer-client"]
        };
        var principal = AppPrincipal("observer-client");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldNotBeNull();
    }

    private static ClaimsPrincipal UnscopedAppPrincipal(string clientId, string scp, params string[] roles)
    {
        var principal = AppPrincipal(clientId, roles);
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim("scp", scp));
        return principal;
    }

    [Fact]
    public void UnscopedValueInScp_AppOnlyTokensReadOnly_MarksTheTokenReadOnly()
    {
        var options = new EntraIdAuthOptions { AllowedClientIds = ["agent-client"], AppOnlyTokens = AppOnlyTokenAccess.ReadOnly };
        var principal = UnscopedAppPrincipal("agent-client", "/", "Data.Read");

        EntraTokenPolicy.Apply(principal, options, Resolver).ShouldBeNull();

        principal.IsReadOnly().ShouldBeTrue();
    }

    [Fact]
    public void UnscopedValueInScp_AppOnlyTokensDeny_RejectsTheToken()
    {
        var options = new EntraIdAuthOptions { AllowedClientIds = ["agent-client"], AppOnlyTokens = AppOnlyTokenAccess.Deny };

        EntraTokenPolicy.Apply(UnscopedAppPrincipal("agent-client", "/", "Data.Read"), options, Resolver)
            .ShouldBe("App-only tokens are not accepted.");
    }

    [Fact]
    public void UnscopedValueInScp_WithoutApplicationRole_IsRejected()
    {
        var options = new EntraIdAuthOptions { AllowedClientIds = ["agent-client"], AppOnlyTokens = AppOnlyTokenAccess.ReadOnly };

        EntraTokenPolicy.Apply(UnscopedAppPrincipal("agent-client", "/"), options, Resolver).ShouldNotBeNull();
    }
}
