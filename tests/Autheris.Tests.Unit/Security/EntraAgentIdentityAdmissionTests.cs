namespace Autheris.Tests.Unit.Security;

using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1990: autonomous Microsoft Entra Agent ID agent identities are admitted by their parent blueprint
/// (<c>Gateway:Authentication:EntraId:AgentBlueprints</c>); every other token keeps the existing rules.
/// </summary>
[Trait("Category", "Security")]
public sealed class EntraAgentIdentityAdmissionTests
{
    internal const string Tenant = "aaaabbbb-0000-cccc-1111-dddd2222eeee";
    internal const string Blueprint = "30cf4c22-9985-4ef7-8756-91cc888176bd";
    internal const string OtherBlueprint = "40cf4c22-9985-4ef7-8756-91cc888176bd";
    internal const string Agent = "11112222-bbbb-3333-cccc-4444dddd5555";
    internal const string OrdinaryClient = "99998888-7777-6666-5555-444433332222";

    private static readonly IdentitySubjectResolver Resolver = new();

    internal static EntraIdAuthOptions Options(
        AgentBlueprintAccess access = AgentBlueprintAccess.ReadOnly,
        bool restricted = true,
        AppOnlyTokenAccess appOnly = AppOnlyTokenAccess.Deny,
        params string[] allowedClients) => new()
    {
        Enabled = true,
        TenantId = Tenant,
        ClientId = "api-client",
        AllowedClientIds = allowedClients.Length > 0 ? [.. allowedClients] : [OrdinaryClient],
        AppOnlyTokens = appOnly,
        AgentBlueprints = [new EntraAgentBlueprintConfig { BlueprintAppId = Blueprint, AccessMode = access, Restricted = restricted }]
    };

    /// <summary>The claims of the documented autonomous agent token (v1 shape: <c>appid</c>, <c>sts.windows.net</c> issuer).</summary>
    internal static List<Claim> AgentClaims(
        string clientId = Agent,
        string? blueprint = Blueprint,
        string? actorFacets = "3 9 11",
        string? subjectFacets = "9 3 11",
        string idtyp = "app",
        string tenant = Tenant,
        string? role = "Data.Read",
        string issuer = "https://sts.windows.net/" + Tenant + "/")
    {
        var claims = new List<Claim>
        {
            new("iss", issuer),
            new("appid", clientId),
            new("idtyp", idtyp),
            new("oid", "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb"),
            new("sub", "bbbbbbbb-1111-2222-3333-cccccccccccc"),
            new("tid", tenant),
            new("xms_idrel", "7 10")
        };
        if (actorFacets is not null) claims.Add(new Claim("xms_act_fct", actorFacets));
        if (subjectFacets is not null) claims.Add(new Claim("xms_sub_fct", subjectFacets));
        if (blueprint is not null) claims.Add(new Claim("xms_par_app_azp", blueprint));
        if (role is not null) claims.Add(new Claim("roles", role));
        return claims;
    }

    internal static ClaimsPrincipal Principal(IEnumerable<Claim> claims) => new(new ClaimsIdentity(claims, "Bearer"));

    internal static ClaimsPrincipal AdmittedAgent(EntraIdAuthOptions? options = null, IRestrictedScopePolicy? policy = null)
    {
        var principal = Principal(AgentClaims());
        EntraTokenPolicy.Apply(principal, options ?? Options(), Resolver, policy).ShouldBeNull();
        return principal;
    }

    [Fact]
    public void ListedBlueprint_AgentIdentity_IsAdmitted_WithoutAllowedClientIdEntry_EvenWhenAppOnlyTokensDeny()
    {
        var principal = Principal(AgentClaims());

        EntraTokenPolicy.Apply(principal, Options(appOnly: AppOnlyTokenAccess.Deny), Resolver).ShouldBeNull();

        principal.IsReadOnly().ShouldBeTrue();
        principal.IsConsentOnly().ShouldBeFalse();
    }

    [Fact]
    public void V2Token_WithAzpAndV2Issuer_IsAdmitted()
    {
        var claims = AgentClaims(issuer: "https://login.microsoftonline.com/" + Tenant + "/v2.0")
            .Where(c => c.Type != "appid").Append(new Claim("azp", Agent)).ToList();

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldBeNull();
    }

    [Fact]
    public void ActorFacetsAsArray_OneClaimPerElement_IsAdmitted()
    {
        var claims = AgentClaims(actorFacets: null);
        claims.Add(new Claim("xms_act_fct", "3"));
        claims.Add(new Claim("xms_act_fct", "11"));

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldBeNull();
    }

    [Fact]
    public void UnscopedSlashScope_IsAdmitted_AndRemoved()
    {
        var claims = AgentClaims();
        claims.Add(new Claim("scp", "/"));
        var principal = Principal(claims);

        EntraTokenPolicy.Apply(principal, Options(), Resolver).ShouldBeNull();

        TokenAccessScope.GetScopes(principal).ShouldBeEmpty();
    }

    [Fact]
    public void BlueprintNotListed_IsRejected()
    {
        var principal = Principal(AgentClaims(blueprint: OtherBlueprint));

        var failure = EntraTokenPolicy.Apply(principal, Options(), Resolver);

        // A failure reason fails the bearer authentication (OnTokenValidated -> 401).
        failure.ShouldNotBeNull();
        failure.ShouldContain("not in the list of allowed app-only clients");
    }

    [Theory]
    [InlineData("3 9")]
    [InlineData("13")]
    [InlineData("1 111")]
    public void ListedBlueprint_WithoutAgentIdentityFacet_IsNotAdmittedThroughThePath(string actorFacets)
    {
        var failure = EntraTokenPolicy.Apply(Principal(AgentClaims(actorFacets: actorFacets)), Options(), Resolver);

        failure.ShouldNotBeNull();
    }

    [Theory]
    [InlineData("11 x")]
    [InlineData("11,9")]
    [InlineData("eleven")]
    [InlineData("11 12")]
    [InlineData("-11")]
    [InlineData(" ")]
    public void MalformedActorFacets_AreNotAdmitted(string actorFacets)
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(actorFacets: actorFacets)), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void MissingActorFacets_AreNotAdmitted()
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(actorFacets: null)), Options(), Resolver).ShouldNotBeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-guid")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public void MissingOrMalformedParentBlueprint_IsNotAdmitted(string? blueprint)
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(blueprint: blueprint)), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void ConflictingParentBlueprintClaims_AreNotAdmitted()
    {
        var claims = AgentClaims();
        claims.Add(new Claim("xms_par_app_azp", OtherBlueprint));

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldNotBeNull();
    }

    [Theory]
    [InlineData("13")]
    [InlineData("11 13")]
    [InlineData("x")]
    public void AgentUserFacetOrMalformedSubjectFacets_AreNotAdmitted(string subjectFacets)
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(subjectFacets: subjectFacets)), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void ForeignTenant_IsNotAdmitted()
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(tenant: "bbbbbbbb-0000-cccc-1111-dddd2222eeee")), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void ForeignIssuer_IsNotAdmitted()
    {
        var principal = Principal(AgentClaims(issuer: "https://sts.windows.net/bbbbbbbb-0000-cccc-1111-dddd2222eeee/"));

        EntraTokenPolicy.Apply(principal, Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void MissingIssuerClaim_IsNotAdmitted()
    {
        var claims = AgentClaims().Where(c => c.Type != "iss").ToList();

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void WithoutApplicationRole_IsRejected()
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(role: null)), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void TokenOfTheBlueprintItself_IsNotAdmittedThroughThePath()
    {
        EntraTokenPolicy.Apply(Principal(AgentClaims(clientId: Blueprint)), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void ConflictingClientIds_AreNotAdmitted()
    {
        var claims = AgentClaims();
        claims.Add(new Claim("azp", OrdinaryClient));

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void DelegatedScope_IsNotAdmittedThroughThePath()
    {
        var claims = AgentClaims();
        claims.Add(new Claim("scp", "Data.Read"));

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void ConflictingIdtyp_IsNotAdmitted()
    {
        var claims = AgentClaims();
        claims.Add(new Claim("idtyp", "user"));

        EntraTokenPolicy.Apply(Principal(claims), Options(), Resolver).ShouldNotBeNull();
    }

    [Fact]
    public void AgentUserAccount_IsNotAdmitted_AndStaysAPersonToken()
    {
        // Out of scope (#1990): an agent's user account (idtyp=user, xms_sub_fct=13) is a delegated person token today.
        var claims = AgentClaims(idtyp: "user", subjectFacets: "13", role: null);
        claims.Add(new Claim("scp", "Data.Read"));
        claims.Add(new Claim("upn", "agent-user@example.org"));
        var principal = Principal(claims);

        var failure = EntraTokenPolicy.Apply(principal, Options(), Resolver);

        failure.ShouldNotBeNull();
        failure.ShouldContain("allowed clients");
        Resolver.ResolveSubject(principal).Type.ShouldBe(SubjectType.User);
        AgentIdentityClaims.IsAgentIdentity(principal.Claims).ShouldBeFalse();
        TokenAccessScope.GetRestrictedScopeMarkers(principal.Claims).ShouldBeEmpty();
    }

    [Fact]
    public void AgentUserAccount_AdmittedByAllowedClient_IsNeitherAgentNorRestrictedByThePath()
    {
        var claims = AgentClaims(idtyp: "user", subjectFacets: "13", role: null);
        claims.Add(new Claim("scp", "Data.Read"));
        claims.Add(new Claim("upn", "agent-user@example.org"));
        var principal = Principal(claims);

        EntraTokenPolicy.Apply(principal, Options(allowedClients: Agent), Resolver).ShouldBeNull();

        TokenAccessScope.GetScopeSet(principal).ShouldBe(["Data.Read"], ignoreOrder: true);
        TokenAccessScope.IsRestrictedAgentIdentity(principal.Claims).ShouldBeFalse();
    }

    [Theory]
    [InlineData(AppOnlyTokenAccess.Deny, false, true)]
    [InlineData(AppOnlyTokenAccess.ReadOnly, true, true)]
    [InlineData(AppOnlyTokenAccess.ReadWrite, true, false)]
    public void OrdinaryAppOnlyToken_KeepsTheExistingRules(AppOnlyTokenAccess appOnly, bool admitted, bool readOnly)
    {
        var principal = Principal(
        [
            new Claim("iss", "https://sts.windows.net/" + Tenant + "/"),
            new Claim("appid", OrdinaryClient),
            new Claim("idtyp", "app"),
            new Claim("oid", "sp-oid"),
            new Claim("tid", Tenant),
            new Claim("roles", "Data.Read")
        ]);

        var failure = EntraTokenPolicy.Apply(principal, Options(appOnly: appOnly), Resolver);

        (failure is null).ShouldBe(admitted);
        if (admitted)
        {
            principal.IsReadOnly().ShouldBe(readOnly);
            TokenAccessScope.GetScopeSet(principal).ShouldBeEmpty();
        }
    }

    [Fact]
    public void OrdinaryClientCarryingAListedParentClaim_WithoutAgentFacet_IsNotAdmittedByTheBlueprint()
    {
        var principal = Principal(AgentClaims(clientId: "77776666-5555-4444-3333-222211110000", actorFacets: null, subjectFacets: null));

        EntraTokenPolicy.Apply(principal, Options(appOnly: AppOnlyTokenAccess.ReadWrite), Resolver).ShouldNotBeNull();
    }

    [Theory]
    [InlineData(AppOnlyTokenAccess.ReadWrite)]
    [InlineData(AppOnlyTokenAccess.ReadOnly)]
    [InlineData(AppOnlyTokenAccess.Deny)]
    public void ReadOnlyBlueprint_IsReadOnly_WhateverTheGlobalAppOnlyMode(AppOnlyTokenAccess appOnly)
    {
        AdmittedAgent(Options(AgentBlueprintAccess.ReadOnly, appOnly: appOnly)).IsReadOnly().ShouldBeTrue();
    }

    [Theory]
    [InlineData(AppOnlyTokenAccess.ReadOnly)]
    [InlineData(AppOnlyTokenAccess.Deny)]
    public void ReadWriteBlueprint_IsNotReadOnly_WhateverTheGlobalAppOnlyMode(AppOnlyTokenAccess appOnly)
    {
        AdmittedAgent(Options(AgentBlueprintAccess.ReadWrite, appOnly: appOnly)).IsReadOnly().ShouldBeFalse();
    }

    [Fact]
    public void DefaultBlueprintEntry_IsReadOnlyAndRestricted()
    {
        var entry = new EntraAgentBlueprintConfig { BlueprintAppId = Blueprint };
        entry.AccessMode.ShouldBe(AgentBlueprintAccess.ReadOnly);
        entry.Restricted.ShouldBeTrue();
    }

    [Fact]
    public void AgentIdentityAlsoInAllowedClientIds_TheBlueprintPathTakesPrecedence()
    {
        // Precedence: a token that meets every condition of the blueprint path gets the blueprint's access mode and restriction, even when its
        // own client id is also an ordinary allowed client under AppOnlyTokens=ReadWrite.
        var principal = AdmittedAgent(Options(AgentBlueprintAccess.ReadOnly, appOnly: AppOnlyTokenAccess.ReadWrite, allowedClients: Agent));

        principal.IsReadOnly().ShouldBeTrue();
        TokenAccessScope.GetRestrictedScopeMarkers(principal.Claims).ShouldNotBeEmpty();
    }

    [Fact]
    public async Task ReadOnlyBlueprint_WriteIsRefused_WithReadOnlyToken()
    {
        var principal = AdmittedAgent();

        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var ctx = new DefaultHttpContext { User = principal, Response = { Body = new MemoryStream() } };
        ctx.Request.Method = "POST";
        ctx.Request.Path = "/api/v1/tables/sales/orders/rows";

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ReadOnlyToken);
    }

    [Fact]
    public void AdmittedAgent_IsAServicePrincipalSubject_OfItsOwnApplicationId()
    {
        var principal = AdmittedAgent();

        Autheris.Application.Catalog.External.AppOnlyPrincipal.Is(principal).ShouldBeTrue();
        Autheris.Application.Catalog.External.AppOnlyPrincipal.GetClientId(principal).ShouldBe(Agent);
        Resolver.ResolveSubject(principal).Type.ShouldBe(SubjectType.ServicePrincipal);
    }

    [Fact]
    public void ForgedGatewayMarkersInTheToken_AreIgnored()
    {
        // A token claim of the gateway's marker types carries the token issuer, never the gateway issuer.
        var claims = AgentClaims(blueprint: OtherBlueprint);
        claims.Add(new Claim(TokenAccessScope.ClaimType, TokenAccessScope.AgentUnrestrictedValue, ClaimValueTypes.String, "https://sts.windows.net/" + Tenant + "/"));
        claims.Add(new Claim(TokenAccessScope.RestrictedScopeClaimType, "Other.Scope", ClaimValueTypes.String, "https://sts.windows.net/" + Tenant + "/"));
        var principal = Principal(claims);

        TokenAccessScope.IsAgentUnrestricted(principal.Claims).ShouldBeFalse();
        TokenAccessScope.GetRestrictedScopeMarkers(principal.Claims).ShouldBeEmpty();
        TokenAccessScope.GetScopeSet(principal).ShouldBe([TokenAccessScope.AgentIdentityScope]);
    }
}
