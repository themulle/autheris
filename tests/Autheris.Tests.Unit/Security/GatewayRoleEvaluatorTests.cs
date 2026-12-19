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

        // Unprefixed DataProduct* and wildcard *:DataProduct* never confer product roles.
        var invalidProducts = MakePrincipal(roles: ["DataProductAdmin", "DataProductSync", "*:DataProductAdmin", "*:DataProductSync"]);
        evaluator.GetEffectiveRoles(invalidProducts).ShouldBeEmpty();

        // Prefixed TenantAdmin and DataProduct* grant nothing.
        var prefixed = MakePrincipal(roles: ["tenant-a:TenantAdmin", "tenant-a:DataProductAdmin", "tenant-a:DataProductSync"]);
        evaluator.GetEffectiveRoles(prefixed).ShouldBeEmpty();
    }

    [Fact]
    public void GetEffectiveRoles_PreservesForwardAuthClusterAdminBlock_AndAllowedGatewayRolesIntersection()
    {
        var evaluator = new GatewayRoleEvaluator();

        var forwardAuth = MakePrincipal(
            scheme: GatewayAdminPolicy.ForwardAuthScheme,
            allowedGatewayRoles: [GatewayRole.GatewayAdmin, GatewayRole.GovernanceAdmin],
            roles: ["ClusterAdmin", "GovernanceAdmin"]);

        var effective = evaluator.GetEffectiveRoles(forwardAuth);
        effective.ShouldBe([GatewayRole.GovernanceAdmin]);
        effective.ShouldNotContain(GatewayRole.GatewayAdmin);

        var restricted = MakePrincipal(
            allowedGatewayRoles: [GatewayRole.Consumer],
            roles: ["GovernanceAdmin", "Consumer"]);
        evaluator.GetEffectiveRoles(restricted).ShouldBe([GatewayRole.Consumer]);
    }

    [Fact]
    public void HasGlobalRole_MatchesOnlyUnprefixedRoles_AndFailsClosed()
    {
        // An unprefixed role matches; a prefixed value next to it is ignored.
        var unprefixed = MakePrincipal(roles: ["GovernanceAdmin", "tenant-b:GovernanceAdmin"]);
        GatewayRoleEvaluator.HasGlobalRole(unprefixed, nameof(GatewayRole.GovernanceAdmin)).ShouldBeTrue();

        // Prefixed values grant nothing.
        var prefixedOnly = MakePrincipal(roles: "tenant-a:GovernanceAdmin");
        GatewayRoleEvaluator.HasGlobalRole(prefixedOnly, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        var prefixedAdmin = MakePrincipal(roles: "tenant-a:TenantAdmin");
        GatewayRoleEvaluator.HasGlobalRole(prefixedAdmin, nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse();

        // Wildcard *:Role never matches HasGlobalRole.
        var wildcard = MakePrincipal(roles: "*:GovernanceAdmin");
        GatewayRoleEvaluator.HasGlobalRole(wildcard, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();

        // ForwardAuth ClusterAdmin and disallowed roles fail closed.
        var forwardCluster = MakePrincipal(scheme: GatewayAdminPolicy.ForwardAuthScheme, roles: "ClusterAdmin");
        GatewayRoleEvaluator.HasGlobalRole(forwardCluster, nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse();

        var disallowed = MakePrincipal(allowedGatewayRoles: [GatewayRole.Consumer], roles: "GovernanceAdmin");
        GatewayRoleEvaluator.HasGlobalRole(disallowed, nameof(GatewayRole.GovernanceAdmin)).ShouldBeFalse();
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
            NSubstitute.Substitute.For<Autheris.Application.Audit.IAuditWriter>(),
            options: options);

        var raw = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-TEST-ADMIN"),
            new Claim(ClaimTypes.Role, "GovernanceAdmin")
        ], TestAuthHandler.SchemeName));

        var processed = await pipeline.ProcessAsync(raw, TestAuthHandler.SchemeName, null, CancellationToken.None);
        var evaluator = new GatewayRoleEvaluator(registry);

        evaluator.HasRole(processed, GatewayRole.GovernanceAdmin).ShouldBeTrue();
        GatewayPolicies.HasRole(processed, GatewayRole.GovernanceAdmin).ShouldBeTrue();
    }
#endif

    [Fact]
    public void GetEffectiveRoles_And_HasExactRole_RejectWildcardsAndPrefixedRoles()
    {
        var evaluator = new GatewayRoleEvaluator();

        // Wildcard *:Role must never satisfy GetEffectiveRoles, HasRole, or HasExactRole.
        var wildcard = MakePrincipal(roles: ["*:Consumer", "*:SchemaPublisher", "*:TenantAdmin"]);
        evaluator.GetEffectiveRoles(wildcard).ShouldBeEmpty();
        evaluator.HasRole(wildcard, GatewayRole.Consumer).ShouldBeFalse();
        evaluator.HasExactRole(wildcard, nameof(GatewayRole.Consumer)).ShouldBeFalse();
        evaluator.HasExactRole(wildcard, nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse();

        // Prefixed roles grant nothing.
        var prefixed = MakePrincipal(roles: ["tenant-b:Consumer", "tenant-b:TenantAdmin"]);
        evaluator.GetEffectiveRoles(prefixed).ShouldBeEmpty();
        evaluator.HasRole(prefixed, GatewayRole.Consumer).ShouldBeFalse();
        evaluator.HasExactRole(prefixed, nameof(GatewayRole.Consumer)).ShouldBeFalse();
        evaluator.HasExactRole(prefixed, nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse();

        // The ClusterAdmin alias yields GatewayAdmin, never a prefixed product role.
        var clusterAdmin = MakePrincipal(roles: ["ClusterAdmin", "tenant-b:DataProductAdmin"]);
        evaluator.GetEffectiveRoles(clusterAdmin).ShouldBe([GatewayRole.GatewayAdmin]);
        evaluator.HasRole(clusterAdmin, GatewayRole.Consumer).ShouldBeTrue();
        evaluator.HasExactRole(clusterAdmin, nameof(GatewayRole.DataProductAdmin)).ShouldBeFalse();
    }

    [Fact]
    public void SecurityPrincipalContext_HasRole_PrefixedRolesGrantNothing()
    {
        var prefixed = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-GOV"),
            GroupSids = new HashSet<Sid>(),
            Roles = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "tenant-a:GovernanceAdmin", "*:GovernanceAdmin", "tenant-a:ClusterAdmin" },
            AuthenticationScheme = "Bearer"
        };

        prefixed.HasRole(GatewayRole.GovernanceAdmin).ShouldBeFalse();
        prefixed.HasRole(GatewayRole.Consumer).ShouldBeFalse();
        prefixed.HasRole(GatewayRole.GatewayAdmin).ShouldBeFalse();
    }
}
