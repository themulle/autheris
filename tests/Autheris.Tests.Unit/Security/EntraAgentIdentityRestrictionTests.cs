namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.View;
using Autheris.Application.State.Caching.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Interceptors;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Mcp.ScopeLevelTestKit;
using static Autheris.Tests.Unit.Security.EntraAgentIdentityAdmissionTests;

/// <summary>
/// Issue #1990: an admitted agent identity is a restricted caller (<c>Gateway:Governance:RestrictedScopes</c>) unless its blueprint explicitly
/// opts out, and it is authorized strictly on its own subject: nothing is inherited from the blueprint.
/// </summary>
[Trait("Category", "Security")]
public sealed class EntraAgentIdentityRestrictionTests
{
    private const string Restricted = "Agent.Read";
    private static readonly TableMetadata Meta = CreateTable(gradeSensitive: true);
    private static readonly IRestrictedScopePolicy Policy = RestrictedScopePolicy.FromOptions(new RestrictedScopeOptions { Scopes = [Restricted] });
    private static readonly string[] Columns = ["id", "grade"];

    private const string AgentObjectId = "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb";
    private const string BlueprintObjectId = "cccccccc-0000-1111-2222-dddddddddddd";

    private static ConsentColumnRule IdClear => Rule("id", ColumnAccessLevel.Clear);

    private static ClaimsPrincipal DelegatedRestricted() => new(new ClaimsIdentity(
    [
        new Claim("azp", OrdinaryClient),
        new Claim("idtyp", "user"),
        new Claim("oid", "user-oid"),
        new Claim("scp", Restricted)
    ], "Bearer"));

    private static TableAccessDecision Resolve(IReadOnlyList<Consent> consents, ClaimsPrincipal principal, string subject = UserSid) =>
        new ConsentResolutionService(null, Policy, null).ResolveAccess(
            new Sid(subject), new HashSet<Sid>(), new HashSet<string>(), Orders, consents, DatabaseDialect.SqlServer,
            callerScopes: TokenAccessScope.GetScopeSet(principal.Claims));

    private static Dictionary<string, ColumnAccessLevel> Levels(TableAccessDecision decision) =>
        Columns.ToDictionary(c => c, c => decision.IsAllowed ? decision.GetEffectiveColumnAccess(c, Meta) : ColumnAccessLevel.Deny);

    public static TheoryData<string> ConsentShapes() => new()
    {
        "base-clear",
        "base-and-scope-clear",
        "base-clear-scope-mask",
        "scope-only-clear",
        "scope-deny-on-plain-column",
        "other-scope-only-clear",
    };

    private static Consent[] Shape(string name) => name switch
    {
        "base-clear" => [Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear))],
        "base-and-scope-clear" => [Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear), Rule("grade", ColumnAccessLevel.Clear, Restricted))],
        "base-clear-scope-mask" => [Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear), Rule("grade", ColumnAccessLevel.Mask, Restricted))],
        "scope-only-clear" => [Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear, Restricted))],
        "scope-deny-on-plain-column" => [Allow(IdClear, Rule("id", ColumnAccessLevel.Deny, Restricted), Rule("grade", ColumnAccessLevel.Clear))],
        "other-scope-only-clear" => [Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear, "Analyst.Full"))],
        _ => throw new ArgumentOutOfRangeException(nameof(name))
    };

    [Theory]
    [MemberData(nameof(ConsentShapes))]
    public void SameDatasetAndGrant_AgentIdentitySeesExactlyWhatARestrictedDelegatedTokenSees(string shape)
    {
        var agent = AdmittedAgent(policy: Policy);
        var consents = Shape(shape);

        var agentDecision = Resolve(consents, agent);
        var delegatedDecision = Resolve(consents, DelegatedRestricted());

        Levels(agentDecision).ShouldBe(Levels(delegatedDecision));
        (agentDecision.ScopeClearance is null).ShouldBe(delegatedDecision.ScopeClearance is null);
        agentDecision.ScopeClearance.ShouldNotBeNull();
    }

    [Fact]
    public void AdmittedAgent_HoldsTheConfiguredRestrictedScopes_AsGovernanceScopesOnly()
    {
        var agent = AdmittedAgent(policy: Policy);

        TokenAccessScope.GetScopeSet(agent).ShouldBe([Restricted]);
        TokenAccessScope.GetScopeSet(agent.Claims).ShouldBe([Restricted]);
        TokenAccessScope.GetTokenScopes(agent).ShouldBe([Restricted]);

        // Never a delegated permission: no scp, no HasScope, no DML capability, no external API permission.
        TokenAccessScope.GetScopes(agent).ShouldBeEmpty();
        agent.HasScope(Restricted).ShouldBeFalse();
        agent.HasWriteScope().ShouldBeFalse();
        TokenAccessScope.GetDelegatedScopeSet(agent.Claims).ShouldBeEmpty();
        ExternalApiPermissions.HasDelegatedScope(agent, Restricted).ShouldBeFalse();
    }

    [Fact]
    public void RestrictedScopeNamedLikeAnApiPermission_GrantsNoExternalApiPermission()
    {
        var policy = RestrictedScopePolicy.FromOptions(new RestrictedScopeOptions { Scopes = [ExternalApiPermissions.CatalogRead] });
        var agent = AdmittedAgent(policy: policy);

        TokenAccessScope.GetScopeSet(agent).ShouldContain(ExternalApiPermissions.CatalogRead);
        ExternalApiPermissions.HasDelegatedScope(agent, ExternalApiPermissions.CatalogRead).ShouldBeFalse();
        ExternalApiPermissions.HasAnyExternalScope(agent).ShouldBeFalse();
    }

    [Fact]
    public void WriteScopeConfiguredAsRestricted_IsNeverMarked()
    {
        var policy = RestrictedScopePolicy.FromOptions(new RestrictedScopeOptions { Scopes = [Restricted, TokenAccessScope.WriteScope] });
        var agent = AdmittedAgent(Options(AgentBlueprintAccess.ReadWrite), policy);

        TokenAccessScope.GetRestrictedScopeMarkers(agent.Claims).ShouldBe([Restricted]);
        agent.HasWriteScope().ShouldBeFalse();
    }

    [Theory]
    [MemberData(nameof(ConsentShapes))]
    public void WithoutExplicitOptOut_AnAgentIdentityIsNeverUnrestricted_EvenWhenItsMarkersAreLost(string shape)
    {
        // A principal rebuilt from the raw token claims only (no gateway markers) still counts as a restricted caller.
        var raw = Principal(AgentClaims());
        var consents = Shape(shape);

        TokenAccessScope.GetScopeSet(raw).ShouldBe([TokenAccessScope.AgentIdentityScope]);
        Policy.HeldBy(TokenAccessScope.GetScopeSet(raw)).ShouldBe([Restricted]);
        var decision = Resolve(consents, raw);
        if (decision.IsAllowed)
        {
            decision.ScopeClearance.ShouldNotBeNull();
            decision.GetEffectiveColumnAccess("grade", Meta).ShouldNotBe(ColumnAccessLevel.Clear);
        }
    }

    [Fact]
    public void ExplicitOptOut_IsUnrestricted()
    {
        var agent = AdmittedAgent(Options(restricted: false), Policy);

        TokenAccessScope.GetScopeSet(agent).ShouldBeEmpty();
        TokenAccessScope.IsRestrictedAgentIdentity(agent.Claims).ShouldBeFalse();
        var decision = Resolve(Shape("base-clear"), agent);
        decision.ScopeClearance.ShouldBeNull();
        decision.GetEffectiveColumnAccess("grade", Meta).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public void RestrictionDisabled_AgentIsTreatedLikeAnyRestrictedScopeHolder()
    {
        // The master switch (Development only) lifts the restriction for every caller alike.
        var agent = AdmittedAgent(policy: RestrictedScopePolicy.Disabled);

        RestrictedScopePolicy.Disabled.HeldBy(TokenAccessScope.GetScopeSet(agent)).ShouldBeEmpty();
    }

    [Fact]
    public void McpSessionPrincipal_CarriesTheAgentMarkers_WithTheGatewayIssuer()
    {
        var agent = AdmittedAgent(policy: Policy);
        var session = new McpSessionContext(
            "s1", "token-realm|" + Agent, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            IsReadOnly: true,
            AdditionalClaims: new Dictionary<string, string>
            {
                ["xms_act_fct"] = "3 9 11",
                ["xms_par_app_azp"] = Blueprint,
                [TokenAccessScope.RestrictedScopeClaimType] = "Forged.Scope"
            },
            IsAppOnly: true)
        {
            AgentRestrictedScopes = TokenAccessScope.GetRestrictedScopeMarkers(agent.Claims),
        };

        var principal = McpProtocolHandler.BuildPrincipalFromSession(session)!;

        TokenAccessScope.GetScopeSet(principal).ShouldBe([Restricted]);
        principal.IsReadOnly().ShouldBeTrue();
    }

    [Fact]
    public void McpSessionPrincipal_WithoutMarkers_IsRestrictedByTheFallback_AndOptOutIsCarried()
    {
        var additional = new Dictionary<string, string> { ["xms_act_fct"] = "11", ["xms_par_app_azp"] = Blueprint };
        var bare = new McpSessionContext("s1", "token-realm|" + Agent, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, AdditionalClaims: additional, IsAppOnly: true);
        var optedOut = bare with { AgentUnrestricted = true };

        TokenAccessScope.GetScopeSet(McpProtocolHandler.BuildPrincipalFromSession(bare)).ShouldBe([TokenAccessScope.AgentIdentityScope]);
        TokenAccessScope.GetScopeSet(McpProtocolHandler.BuildPrincipalFromSession(optedOut)).ShouldBeEmpty();
    }

    [Fact]
    public void GatewayMarkerTypes_AreNeverCarriedAsAdditionalMcpClaims()
    {
        McpProtocolHandler.IsAllowedAdditionalClaimType(TokenAccessScope.RestrictedScopeClaimType).ShouldBeFalse();
        McpProtocolHandler.IsAllowedAdditionalClaimType(TokenAccessScope.ClaimType).ShouldBeFalse();
    }

    [Fact]
    public async Task AgentIdentity_ReadsWithinItsOwnGrants_AndAGrantToTheBlueprintGivesItNothing()
    {
        var pipeline = TestIdentityPipeline.Create(TestIdentityPipeline.TokenRealm());
        var agent = await pipeline.ProcessAsync(AdmittedAgent(policy: Policy), "Bearer", null, CancellationToken.None);
        var subject = agent.GetUserSid()!.Value.Value;

        // The subject is the agent identity's own service principal; the blueprint appears nowhere in it.
        subject.ShouldBe("token-realm|" + AgentObjectId);
        subject.ShouldNotContain(Blueprint);

        // The gateway markers survive the pipeline (the decision inputs read them after it).
        TokenAccessScope.GetScopeSet(agent).ShouldBe([Restricted]);
        agent.IsReadOnly().ShouldBeTrue();

        static Consent GrantTo(string grantee) => Retarget(Allow(IdClear, Rule("grade", ColumnAccessLevel.Clear)), grantee);

        // Own grant: allowed, restricted like any restricted caller.
        var own = Resolve([GrantTo(subject)], agent, subject);
        own.IsAllowed.ShouldBeTrue();
        own.GetEffectiveColumnAccess("id", Meta).ShouldBe(ColumnAccessLevel.Clear);
        own.GetEffectiveColumnAccess("grade", Meta).ShouldBe(ColumnAccessLevel.Mask);

        // No grant: nothing.
        Resolve([], agent, subject).IsAllowed.ShouldBeFalse();

        // A grant to the blueprint's own principal (by application id or by its service principal) gives the agent identity nothing.
        Resolve([GrantTo("token-realm|" + Blueprint)], agent, subject).IsAllowed.ShouldBeFalse();
        Resolve([GrantTo("token-realm|" + BlueprintObjectId)], agent, subject).IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public void AgentIdentityWithoutMarkers_MatchesRestrictedDelegatedToken_ForTableRootsOnly()
    {
        var configuredScopes = new[] { Restricted };
        var rawAgent = Principal(AgentClaims());
        var delegated = DelegatedRestricted();

        TableRootsOnlyScopeMiddleware.IsRestricted(rawAgent, configuredScopes).ShouldBe(true);
        TableRootsOnlyScopeMiddleware.IsRestricted(rawAgent, configuredScopes)
            .ShouldBe(TableRootsOnlyScopeMiddleware.IsRestricted(delegated, configuredScopes));
        TableRootsOnlyScopeMiddleware.IsRestricted(rawAgent, []).ShouldBeFalse();
    }

    [Fact]
    public void AgentIdentityWithoutMarkers_MatchesRestrictedDelegatedToken_ForWebSqlView()
    {
        var configuredScopes = new[] { Restricted };
        var rawAgent = Principal(AgentClaims());
        var delegated = DelegatedRestricted();

        WebSqlViewScopePolicy.IsViewDisabled(rawAgent, configuredScopes).ShouldBe(true);
        WebSqlViewScopePolicy.IsViewDisabled(rawAgent, configuredScopes)
            .ShouldBe(WebSqlViewScopePolicy.IsViewDisabled(delegated, configuredScopes));
        WebSqlViewScopePolicy.IsViewDisabled(rawAgent, []).ShouldBeFalse();
    }

    [Fact]
    public async Task AgentIdentityWithoutMarkers_GetsMostRestrictiveConfiguredTier_AndDefaultWhenNoneConfigured()
    {
        const string otherRestricted = "Other.Restricted";
        var policy = RestrictedScopePolicy.FromOptions(new RestrictedScopeOptions { Scopes = [Restricted, otherRestricted] });
        var options = new GatewayOptions
        {
            RateLimiting = new RateLimitingOptions
            {
                ClientTiers = new ClientTierOptions
                {
                    ScopeTierMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [Restricted] = "Enterprise",
                        [otherRestricted] = "Free"
                    },
                    ScopeLimits = new Dictionary<string, ClientTierLimitOverride>(StringComparer.OrdinalIgnoreCase)
                    {
                        [Restricted] = new() { MaxConcurrentQueries = 5 },
                        [otherRestricted] = new() { MaxConcurrentQueries = 1 }
                    }
                }
            }
        };
        var resolver = new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, Microsoft.Extensions.Options.Options.Create(options), policy);
        var rawAgent = Principal(AgentClaims());
        var delegatedMostRestrictive = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("azp", OrdinaryClient),
            new Claim("idtyp", "user"),
            new Claim("oid", "user-oid"),
            new Claim("scp", otherRestricted)
        ], "Bearer"));

        var agentContext = await resolver.ResolveAsync(rawAgent, null, null);
        var delegatedContext = await resolver.ResolveAsync(delegatedMostRestrictive, null, null);

        agentContext.Tier.ShouldBe(ClientTier.Free);
        agentContext.Tier.ShouldBe(delegatedContext.Tier);
        agentContext.Policy.MaxConcurrentQueries.ShouldBe(1);

        var unmappedResolver = new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, Microsoft.Extensions.Options.Options.Create(new GatewayOptions()), policy);
        var unmappedContext = await unmappedResolver.ResolveAsync(rawAgent, null, null);
        unmappedContext.Tier.ShouldBe(ClientTier.Standard);
        unmappedContext.Policy.MaxConcurrentQueries.ShouldBeNull();
    }

    [Fact]
    public async Task ExplicitOptOut_LiftsTableRootsOnly_WebSqlView_AndTierRestrictions()
    {
        var configuredScopes = new[] { Restricted };
        var optedOut = AdmittedAgent(Options(restricted: false), Policy);
        var options = new GatewayOptions
        {
            RateLimiting = new RateLimitingOptions
            {
                ClientTiers = new ClientTierOptions
                {
                    ScopeTierMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [Restricted] = "Free"
                    },
                    ScopeLimits = new Dictionary<string, ClientTierLimitOverride>(StringComparer.OrdinalIgnoreCase)
                    {
                        [Restricted] = new() { MaxConcurrentQueries = 1 }
                    }
                }
            }
        };
        var resolver = new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, Microsoft.Extensions.Options.Options.Create(options), Policy);

        TableRootsOnlyScopeMiddleware.IsRestricted(optedOut, configuredScopes).ShouldBeFalse();
        WebSqlViewScopePolicy.IsViewDisabled(optedOut, configuredScopes).ShouldBeFalse();
        var tierContext = await resolver.ResolveAsync(optedOut, null, null);
        tierContext.Tier.ShouldBe(ClientTier.Standard);
        tierContext.Policy.MaxConcurrentQueries.ShouldBeNull();
    }

    private static Consent Retarget(Consent consent, string grantee) => new()
    {
        TableIdentifier = consent.TableIdentifier,
        Effect = consent.Effect,
        GranteeType = GranteeType.ServicePrincipal,
        GranteeSid = new Sid(grantee),
        ValidFrom = consent.ValidFrom,
        ValidTo = consent.ValidTo,
        ColumnRules = consent.ColumnRules
    };
}
