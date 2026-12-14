namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Security;
using Autheris.Domain.Governance;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;
using Autheris.Api.Endpoints;
using Shouldly;
using Xunit;

/// <summary>
/// Every privilege is a typed <see cref="GatewayRole"/> (bounded by the realm role allowlist) or an approved <see cref="FunctionalRight"/>.
/// Role claim values and OAuth scope values that an identity provider or proxy emits confer nothing beyond that.
/// </summary>
[Trait("Category", "Security")]
public sealed class TypedPrivilegeRoleClaimTests
{
    public static TheoryData<IdentityRealmKind, string> RestrictedRealmRoleClaims()
    {
        var data = new TheoryData<IdentityRealmKind, string>();
        foreach (var kind in new[] { IdentityRealmKind.GenericOidc, IdentityRealmKind.AzureAdB2C, IdentityRealmKind.ForwardAuth })
        {
            foreach (var role in new[] { "CdcIngestionService", "DbtAdmin", "MetricsScraper", "governance:simulate", "governance:admin" })
            {
                data.Add(kind, role);
            }
        }

        return data;
    }

    private static async Task<ClaimsPrincipal> ThroughPipelineAsync(IdentityRealmKind kind, IReadOnlyList<Claim> inbound, params GatewayRole[] allowed)
    {
        var scheme = kind == IdentityRealmKind.ForwardAuth ? GatewayAdminPolicy.ForwardAuthScheme : "Bearer";
        var pipeline = TestIdentityPipeline.Create(TestIdentityPipeline.TokenRealm(kind, allowed));
        var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "svc-1"), new("oid", "svc-1-oid"), new("sub", "svc-1") };
        claims.AddRange(inbound);
        return await pipeline.ProcessAsync(new ClaimsPrincipal(new ClaimsIdentity(claims, scheme)), scheme, null, CancellationToken.None);
    }

    private static void ShouldConferNoListedPrivilege(ClaimsPrincipal principal)
    {
        StreamingCdcEndpoints.IsAuthorizedCdcIngestion(principal).ShouldBeFalse("CDC ingest");
        GatewayPolicies.HasAnyRole(principal, GatewayPolicies.MetricsScrapeRoles).ShouldBeFalse("metrics scrape");
        SemanticMetricCatalogProjection.SeesDefinitionDetails(principal).ShouldBeFalse("dbt administration");
        new GatewayRoleEvaluator().HasRole(principal, GatewayRole.DbtAdmin).ShouldBeFalse("dbt administration");
        QueryAnalysisService.HasSimulatePrivilege(principal).ShouldBeFalse("governance simulation");
    }

    [Theory]
    [MemberData(nameof(RestrictedRealmRoleClaims))]
    public async Task IdentityPipeline_drops_unknown_role_claims_for_restricted_realm(IdentityRealmKind kind, string role)
    {
        var principal = await ThroughPipelineAsync(kind, [new Claim(ClaimTypes.Role, role), new Claim("roles", role)], GatewayRole.Consumer);

        ShouldConferNoListedPrivilege(principal);
        if (GatewayRoleExtensions.TryParseGlobalRole(role, out _))
        {
            principal.GetUserRoles().ShouldNotContain(role);
        }
    }

    [Fact]
    public async Task ForwardAuth_X_Forwarded_Roles_cannot_grant_non_GatewayRole_privileges()
    {
        var principal = await ThroughPipelineAsync(
            IdentityRealmKind.ForwardAuth,
            [
                new Claim(ClaimTypes.Role, "CdcIngestionService"),
                new Claim(ClaimTypes.Role, "DbtAdmin"),
                new Claim(ClaimTypes.Role, "MetricsScraper"),
                new Claim(ClaimTypes.Role, "governance:simulate"),
                new Claim(ClaimTypes.Role, "governance:admin"),
            ],
            GatewayRole.Consumer);

        ShouldConferNoListedPrivilege(principal);
    }

    [Fact]
    public async Task Consumer_realm_with_CdcIngestionService_claim_gets_403_on_cdc_ingest()
    {
        var principal = await ThroughPipelineAsync(IdentityRealmKind.GenericOidc, [new Claim(ClaimTypes.Role, "CdcIngestionService")], GatewayRole.Consumer);

        StreamingCdcEndpoints.IsAuthorizedCdcIngestion(principal).ShouldBeFalse();
    }

    [Fact]
    public async Task Realm_that_allows_the_typed_roles_keeps_them()
    {
        var principal = await ThroughPipelineAsync(
            IdentityRealmKind.GenericOidc,
            [
                new Claim(ClaimTypes.Role, "CdcIngestionService"),
                new Claim(ClaimTypes.Role, "DbtAdmin"),
                new Claim(ClaimTypes.Role, "MetricsScraper"),
            ],
            GatewayRole.Consumer,
            GatewayRole.CdcIngestionService,
            GatewayRole.DbtAdmin,
            GatewayRole.MetricsScraper);

        StreamingCdcEndpoints.IsAuthorizedCdcIngestion(principal).ShouldBeTrue();
        GatewayPolicies.HasAnyRole(principal, GatewayPolicies.MetricsScrapeRoles).ShouldBeTrue();
        SemanticMetricCatalogProjection.SeesDefinitionDetails(principal).ShouldBeTrue();
    }

    [Theory]
    [InlineData("scope", "governance:admin")]
    [InlineData("scope", "governance:simulate")]
    [InlineData("scp", "governance:simulate")]
    [InlineData("scope", "openid GovernanceAdmin governance:admin")]
    [InlineData(ClaimTypes.Role, "governance:admin")]
    [InlineData(ClaimTypes.Role, "governance:simulate")]
    [InlineData("roles", "governance:simulate")]
    public void Query_analysis_simulation_denied_for_scope_claim_governance_admin(string claimType, string value)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "u-1"), new Claim(claimType, value)], "Bearer"));

        QueryAnalysisService.HasSimulatePrivilege(principal).ShouldBeFalse();
    }

    [Fact]
    public void Query_analysis_simulation_requires_the_approved_functional_right_or_governance_admin()
    {
        var withRight = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "u-1"), new Claim(FunctionalRightClaims.ClaimType, FunctionalRight.GovernanceSimulate.Value)], "Bearer"));
        var governanceAdmin = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.NameIdentifier, "u-2"), new Claim(ClaimTypes.Role, nameof(GatewayRole.GovernanceAdmin))], "Bearer"));
        var unauthenticated = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(FunctionalRightClaims.ClaimType, FunctionalRight.GovernanceSimulate.Value)]));

        QueryAnalysisService.HasSimulatePrivilege(withRight).ShouldBeTrue();
        QueryAnalysisService.HasSimulatePrivilege(governanceAdmin).ShouldBeTrue();
        QueryAnalysisService.HasSimulatePrivilege(unauthenticated).ShouldBeFalse();
    }

    [Fact]
    public void Inbound_functional_right_claims_are_produced_only_by_the_pipeline()
    {
        RequireFunctionalRightHandler.FunctionalRightClaimType.ShouldBe(FunctionalRightClaims.ClaimType);
    }

    [Fact]
    public async Task Inbound_functional_right_claim_is_stripped_by_the_pipeline()
    {
        var principal = await ThroughPipelineAsync(
            IdentityRealmKind.GenericOidc,
            [new Claim(FunctionalRightClaims.ClaimType, FunctionalRight.GovernanceSimulate.Value)],
            GatewayRole.Consumer);

        QueryAnalysisService.HasSimulatePrivilege(principal).ShouldBeFalse();
    }

    [Theory]
    [InlineData(GatewayRole.MetricsScraper)]
    [InlineData(GatewayRole.CdcIngestionService)]
    [InlineData(GatewayRole.DbtAdmin)]
    public void Formerly_free_string_privileges_are_implied_by_no_other_role(GatewayRole role)
    {
        foreach (var granted in Enum.GetValues<GatewayRole>())
        {
            if (granted != role)
            {
                granted.Implies(role).ShouldBeFalse($"{granted} must not imply {role}");
            }
        }

        GatewayRoleExtensions.TryParseGlobalRole(role.ToString(), out var parsed).ShouldBeTrue();
        parsed.ShouldBe(role);
    }
}
