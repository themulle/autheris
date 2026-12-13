namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GovernanceCapabilitiesTests
{
    private static readonly ContainerRef DomainContainer = new(ContainerKind.Domain, Guid.Parse("11111111-1111-1111-1111-111111111111"));

    private static ClaimsPrincipal MakePrincipal(
        string scheme = "Bearer",
        IEnumerable<GatewayRole>? allowedGatewayRoles = null,
        params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-TEST-USER")
        };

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

    private static SecurityPrincipalContext MakeContext(
        ClaimsPrincipal principal,
        GroupResolutionStatus groupStatus = GroupResolutionStatus.Complete) =>
        SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupResolutionStatus = groupStatus
        };

    [Fact]
    public async Task Unprefixed_roles_apply_and_prefixed_roles_grant_nothing()
    {
        var capabilities = new GovernanceCapabilities();

        // Unprefixed GovernanceAdmin
        var gov = MakePrincipal(roles: "GovernanceAdmin");
        capabilities.IsGovernance(gov).ShouldBeTrue();
        capabilities.CanEditPolicy(gov).ShouldBeTrue();
        (await capabilities.CanClassifyAsync(MakeContext(gov), DomainContainer, CancellationToken.None)).ShouldBeTrue();

        // A prefixed tenant-a:GovernanceAdmin grants nothing
        var prefixedGov = MakePrincipal(roles: "tenant-a:GovernanceAdmin");
        capabilities.IsGovernance(prefixedGov).ShouldBeFalse();

        // Wildcard *:GovernanceAdmin is always rejected
        var wildcardGov = MakePrincipal(roles: "*:GovernanceAdmin");
        capabilities.IsGovernance(wildcardGov).ShouldBeFalse();

        // A prefixed tenant-a:TenantAdmin grants nothing
        var prefixedIt = MakePrincipal(roles: "tenant-a:TenantAdmin");
        capabilities.IsItAdmin(prefixedIt).ShouldBeFalse();
        capabilities.IsGovernance(prefixedIt).ShouldBeFalse();

        // ForwardAuth without explicit realm-allowed permission cannot escalate to GovernanceAdmin or GatewayAdmin
        var forwardUnpermitted = MakePrincipal(
            scheme: GatewayAdminPolicy.ForwardAuthScheme,
            roles: ["GovernanceAdmin", "TenantAdmin", "ClusterAdmin"]);
        capabilities.IsGovernance(forwardUnpermitted).ShouldBeFalse();
        capabilities.IsItAdmin(forwardUnpermitted).ShouldBeFalse();

        // ForwardAuth with explicit realm-allowed GovernanceAdmin succeeds, while GatewayAdmin still fails
        var forwardPermitted = MakePrincipal(
            scheme: GatewayAdminPolicy.ForwardAuthScheme,
            allowedGatewayRoles: [GatewayRole.GovernanceAdmin, GatewayRole.GatewayAdmin],
            roles: ["GovernanceAdmin", "ClusterAdmin"]);
        capabilities.IsGovernance(forwardPermitted).ShouldBeTrue();
        capabilities.IsItAdmin(forwardPermitted).ShouldBeFalse();
    }

    [Fact]
    public async Task It_alone_cannot_classify()
    {
        var capabilities = new GovernanceCapabilities();

        // The TenantAdmin alias of GatewayAdmin is IT admin, never governance/classifier/policy editor
        var tenantAdminAlias = MakePrincipal(roles: "TenantAdmin");
        var tenantAdminAliasCtx = MakeContext(tenantAdminAlias);
        capabilities.IsItAdmin(tenantAdminAlias).ShouldBeTrue();
        capabilities.IsGovernance(tenantAdminAlias).ShouldBeFalse();
        capabilities.CanEditPolicy(tenantAdminAlias).ShouldBeFalse();
        (await capabilities.CanClassifyAsync(tenantAdminAliasCtx, DomainContainer, CancellationToken.None)).ShouldBeFalse();

        // The ClusterAdmin alias of GatewayAdmin is IT admin, NEVER governance/classifier/policy editor
        var clusterAdmin = MakePrincipal(roles: "ClusterAdmin");
        var clusterAdminCtx = MakeContext(clusterAdmin);
        capabilities.IsItAdmin(clusterAdmin).ShouldBeTrue();
        capabilities.IsGovernance(clusterAdmin).ShouldBeFalse();
        capabilities.CanEditPolicy(clusterAdmin).ShouldBeFalse();
        (await capabilities.CanClassifyAsync(clusterAdminCtx, DomainContainer, CancellationToken.None)).ShouldBeFalse();

        // IsOwnerMemberAsync stub is fail-closed (false for authenticated, degraded, and anonymous)
        var regularUser = MakePrincipal(roles: "Consumer");
        (await capabilities.IsOwnerMemberAsync(MakeContext(regularUser), DomainContainer, CancellationToken.None)).ShouldBeFalse();
        (await capabilities.IsOwnerMemberAsync(MakeContext(regularUser, groupStatus: GroupResolutionStatus.Degraded), DomainContainer, CancellationToken.None)).ShouldBeFalse();
        (await capabilities.IsOwnerMemberAsync(SecurityPrincipalContext.Anonymous(), DomainContainer, CancellationToken.None)).ShouldBeFalse();
    }
}
