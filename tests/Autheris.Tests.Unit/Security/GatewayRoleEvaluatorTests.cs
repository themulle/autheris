namespace Autheris.Tests.Unit.Security;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Identity;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GatewayRoleEvaluatorTests
{
    private static ClaimsPrincipal MakePrincipal(
        string scheme = "Bearer",
        IEnumerable<GatewayRole>? allowedGatewayRoles = null,
        params string[] roles)
    {
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, "S-1-5-21-EVAL") };
        if (tenantId is not null)
        {
            claims.Add(new Claim("tenant_id", tenantId));
        }

        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        if (allowedGatewayRoles is not null)
        {
            claims.Add(RoleResolutionClaims.CreateAllowedGatewayRolesClaim(allowedGatewayRoles));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, scheme));
    }

    [Fact]
    public void GetEffectiveRoles_ExcludesPrefixedAdminRoles_Wildcards_AndUnprefixedProductRoles()
    {
        var evaluator = new GatewayRoleEvaluator();

        // t:GovernanceAdmin and t:ClusterAdmin are never returned by GetEffectiveRoles.
        var prefixedAdmins = MakePrincipal(roles: ["tenant-a:GovernanceAdmin", "tenant-a:ClusterAdmin"]);
        evaluator.GetEffectiveRoles(prefixedAdmins).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(prefixedAdmins).ShouldBeEmpty();

        // Unprefixed DataProduct* and wildcard *:DataProduct* never confer product roles.
        var invalidProducts = MakePrincipal(roles: ["DataProductAdmin", "DataProductSync", "*:DataProductAdmin", "*:DataProductSync"]);
        evaluator.GetEffectiveRoles(invalidProducts).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(invalidProducts).ShouldBeEmpty();

        // Tenant-prefixed TenantAdmin and DataProduct* resolve only for the matching explicit tenantId.
        var tenantScoped = MakePrincipal(roles: ["tenant-a:TenantAdmin", "tenant-a:DataProductAdmin", "tenant-a:DataProductSync"]);
        evaluator.GetEffectiveRoles(tenantScoped).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(tenantScoped).ShouldBeEmpty();
        evaluator.GetEffectiveRoles(tenantScoped).ShouldBe(
            [GatewayRole.TenantAdmin, GatewayRole.DataProductAdmin, GatewayRole.DataProductSync],
            ignoreOrder: true);
    }

    [Fact]
    public void GetEffectiveRoles_PreservesForwardAuthClusterAdminBlock_AndAllowedGatewayRolesIntersection()
    {
        var evaluator = new GatewayRoleEvaluator();

        var forwardAuth = MakePrincipal(
            scheme: ClusterAdminPolicy.ForwardAuthScheme,
            allowedGatewayRoles: [GatewayRole.ClusterAdmin, GatewayRole.GovernanceAdmin],
            roles: ["ClusterAdmin", "GovernanceAdmin"]);

        var effective = evaluator.GetEffectiveRoles(forwardAuth);
        effective.ShouldBe([GatewayRole.GovernanceAdmin]);
        effective.ShouldNotContain(GatewayRole.ClusterAdmin);

        var restricted = MakePrincipal(
            allowedGatewayRoles: [GatewayRole.Consumer],
            roles: ["GovernanceAdmin", "Consumer"]);
        evaluator.GetEffectiveRoles(restricted).ShouldBe([GatewayRole.Consumer]);
    }

    [Fact]
    public void HasTenantBoundRole_FailsClosedOnInvalidOrForeignTenant_AndAllowsMatchingPrefixOrClaim()
    {
        var evaluator = new GatewayRoleEvaluator();

        // Invalid tenant claim fails closed even with GovernanceAdmin or matching prefix.
        var invalidClaim = MakePrincipal(roles: ["GovernanceAdmin", "tenant-a:GovernanceAdmin"]);
        GatewayRoleEvaluator.HasTenantBoundRole(invalidClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();
        GatewayRoleEvaluator.HasTenantBoundRole(invalidClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        // Foreign tenant mismatch fails closed.
        var foreignClaim = MakePrincipal(roles: ["GovernanceAdmin", "tenant-b:GovernanceAdmin"]);
        GatewayRoleEvaluator.HasTenantBoundRole(foreignClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();
        GatewayRoleEvaluator.HasTenantBoundRole(foreignClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeTrue();
        GatewayRoleEvaluator.HasTenantBoundRole(foreignClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeTrue();

        // Matching t:Role works when claim matches or claim is absent and explicit tenant matches.
        var prefixedClaim = MakePrincipal(roles: "tenant-a:GovernanceAdmin");
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeTrue();
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeTrue();
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedClaim, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        var prefixedNoClaim = MakePrincipal(roles: "tenant-a:TenantAdmin");
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedNoClaim, nameof(GatewayRole.TenantAdmin)).ShouldBeTrue();
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedNoClaim, nameof(GatewayRole.TenantAdmin)).ShouldBeFalse();
        GatewayRoleEvaluator.HasTenantBoundRole(prefixedNoClaim, nameof(GatewayRole.TenantAdmin)).ShouldBeFalse();

        // Wildcard *:Role never matches HasTenantBoundRole.
        var wildcard = MakePrincipal(roles: "*:GovernanceAdmin");
        GatewayRoleEvaluator.HasTenantBoundRole(wildcard, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        // ForwardAuth ClusterAdmin and disallowed roles fail closed.
        var forwardCluster = MakePrincipal(scheme: ClusterAdminPolicy.ForwardAuthScheme, roles: "ClusterAdmin");
        GatewayRoleEvaluator.HasTenantBoundRole(forwardCluster, nameof(GatewayRole.ClusterAdmin)).ShouldBeFalse();

        var disallowed = MakePrincipal(allowedGatewayRoles: [GatewayRole.Consumer], roles: "GovernanceAdmin");
        GatewayRoleEvaluator.HasTenantBoundRole(disallowed, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        _ = evaluator;
    }

#if AUTHERIS_TEST_AUTH
    [Fact]
    public async Task TestAuth_ThroughIdentityPipeline_WithUnregisteredDefaultRealm_PreservesRoles()
    {
        var registry = new IdentityRealmRegistry();
        var options = Options.Create(new GatewayOptions());
        var pipeline = new IdentityPipeline(
            registry,
            new GroupSidResolver(null, [], options),
            options: options);

        var raw = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-TEST-ADMIN"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin"),
            new Claim("tenant_id", "warehouse")
        ], TestAuthHandler.SchemeName));

        var processed = await pipeline.ProcessAsync(raw, TestAuthHandler.SchemeName, null, CancellationToken.None);
        var evaluator = new GatewayRoleEvaluator(registry);

        evaluator.HasRole(processed, GatewayRole.GovernanceAdmin).ShouldBeTrue();
        GatewayPolicies.HasRole(processed, GatewayRole.GovernanceAdmin).ShouldBeTrue();
        GatewayPolicies.HasRole(processed, GatewayRole.GovernanceAdmin).ShouldBeFalse();
    }
#endif

    [Fact]
    public void GetEffectiveRoles_And_HasExactRole_RejectWildcards_AndValidateTenantClaims()
    {
        var evaluator = new GatewayRoleEvaluator();

        // Wildcard *:Role must never satisfy GetEffectiveRoles, HasRole, or HasExactRole.
        var wildcard = MakePrincipal(roles: ["*:Consumer", "*:SchemaPublisher", "*:TenantAdmin"]);
        evaluator.GetEffectiveRoles(wildcard).ShouldBeEmpty();
        evaluator.HasRole(wildcard, GatewayRole.Consumer).ShouldBeFalse();
        evaluator.HasExactRole(wildcard, nameof(GatewayRole.Consumer)).ShouldBeFalse();
        evaluator.HasExactRole(wildcard, nameof(GatewayRole.TenantAdmin)).ShouldBeFalse();

        // Invalid tenant claim fails closed in GetEffectiveRoles and HasExactRole, even with ClusterAdmin or matching prefix.
        var invalidClaim = MakePrincipal(roles: ["ClusterAdmin", "tenant-a:Consumer", "Consumer"]);
        evaluator.GetEffectiveRoles(invalidClaim).ShouldBeEmpty();
        evaluator.HasRole(invalidClaim, GatewayRole.ClusterAdmin).ShouldBeFalse();
        evaluator.HasExactRole(invalidClaim, nameof(GatewayRole.ClusterAdmin)).ShouldBeFalse();
        evaluator.HasExactRole(invalidClaim, nameof(GatewayRole.Consumer)).ShouldBeFalse();

        // Cross-tenant tenant_id claim fails closed for non-ClusterAdmin roles in GetEffectiveRoles and HasExactRole.
        var crossTenant = MakePrincipal(roles: ["Consumer", "tenant-b:Consumer", "tenant-b:TenantAdmin"]);
        evaluator.GetEffectiveRoles(crossTenant).ShouldBeEmpty();
        evaluator.HasRole(crossTenant, GatewayRole.Consumer).ShouldBeFalse();
        evaluator.HasExactRole(crossTenant, nameof(GatewayRole.Consumer)).ShouldBeFalse();
        evaluator.HasExactRole(crossTenant, nameof(GatewayRole.TenantAdmin)).ShouldBeFalse();
        evaluator.GetEffectiveRoles(crossTenant).ShouldBe([GatewayRole.Consumer]);

        // Canonical ClusterAdmin remains cross-tenant for global ClusterAdmin, never for foreign tenant-scoped product roles.
        var clusterCrossTenant = MakePrincipal(roles: ["ClusterAdmin", "tenant-b:DataProductAdmin"]);
        evaluator.GetEffectiveRoles(clusterCrossTenant).ShouldBe([GatewayRole.ClusterAdmin]);
        evaluator.HasRole(clusterCrossTenant, GatewayRole.Consumer).ShouldBeTrue();
        evaluator.HasExactRole(clusterCrossTenant, nameof(GatewayRole.DataProductAdmin)).ShouldBeFalse();
    }

    [Fact]
    public void SecurityPrincipalContext_HasRole_SupportsTenantPrefixedGovernanceAdmin_WhileKeepingClusterAdminGlobalOnly()
    {
        var matching = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-GOV"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "tenant-a:GovernanceAdmin" },
            AuthenticationScheme = "Bearer"
        };

        matching.HasRole(GatewayRole.GovernanceAdmin).ShouldBeTrue();
        matching.HasRole(GatewayRole.SecurityAuditor).ShouldBeTrue();
        matching.HasRole(GatewayRole.SchemaPublisher).ShouldBeTrue();
        matching.HasRole(GatewayRole.Consumer).ShouldBeTrue();
        matching.HasRole(GatewayRole.ClusterAdmin).ShouldBeFalse();
        matching.HasRole(GatewayRole.TenantAdmin).ShouldBeFalse();

        var crossTenant = matching with
        {
            TenantRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "tenant-b:GovernanceAdmin", "*:GovernanceAdmin", "tenant-a:ClusterAdmin" }
        };
        crossTenant.HasRole(GatewayRole.GovernanceAdmin).ShouldBeFalse();
        crossTenant.HasRole(GatewayRole.ClusterAdmin).ShouldBeFalse();

        var noTenant = matching with { };
        noTenant.HasRole(GatewayRole.GovernanceAdmin).ShouldBeFalse();
    }
}
