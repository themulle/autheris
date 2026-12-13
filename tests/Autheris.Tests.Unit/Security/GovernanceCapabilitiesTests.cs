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

        if (!string.IsNullOrWhiteSpace(tenantId))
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

    private static SecurityPrincipalContext MakeContext(
        ClaimsPrincipal principal,
        bool tenantSelectedByHeader = false,
        GroupResolutionStatus groupStatus = GroupResolutionStatus.Complete) =>
        SecurityPrincipalContext.FromPrincipal(principal) with
        {
            GroupResolutionStatus = groupStatus
        };

    [Fact]
    public async Task Tenant_scoped_role_only_for_its_tenant()
    {
        var capabilities = new GovernanceCapabilities();

        // Tenant-bound GovernanceAdmin (unprefixed with matching tenant claim)
        var govA = MakePrincipal(roles: "GovernanceAdmin");
        capabilities.IsGovernance(govA).ShouldBeTrue();
        capabilities.IsGovernance(govA).ShouldBeFalse();
        capabilities.CanEditPolicy(govA).ShouldBeTrue();
        capabilities.CanEditPolicy(govA).ShouldBeFalse();
        (await capabilities.CanClassifyAsync(MakeContext(govA), DomainContainer, CancellationToken.None)).ShouldBeTrue();
        (await capabilities.CanClassifyAsync(MakeContext(govA), DomainContainer, CancellationToken.None)).ShouldBeFalse();

        // Explicitly prefixed tenant-a:GovernanceAdmin without tenant claim
        var prefixedGovA = MakePrincipal(roles: "tenant-a:GovernanceAdmin");
        capabilities.IsGovernance(prefixedGovA).ShouldBeTrue();
        capabilities.IsGovernance(prefixedGovA).ShouldBeFalse();

        // Unprefixed GovernanceAdmin without any tenant claim has no tenant scope and must fail closed
        var untetheredGov = MakePrincipal(roles: "GovernanceAdmin");
        capabilities.IsGovernance(untetheredGov).ShouldBeFalse();
        capabilities.IsGovernance(untetheredGov).ShouldBeFalse();

        // Wildcard *:GovernanceAdmin is always rejected
        var wildcardGov = MakePrincipal(roles: "*:GovernanceAdmin");
        capabilities.IsGovernance(wildcardGov).ShouldBeFalse();

        // TenantAdmin is IT admin only for its own tenant, never GovernanceAdmin
        var itA = MakePrincipal(roles: "tenant-a:TenantAdmin");
        capabilities.IsItAdmin(itA).ShouldBeTrue();
        capabilities.IsItAdmin(itA).ShouldBeFalse();
        capabilities.IsGovernance(itA).ShouldBeFalse();

        // ForwardAuth without explicit realm-allowed permission cannot escalate to GovernanceAdmin or TenantAdmin
        var forwardUnpermitted = MakePrincipal(
            scheme: GatewayAdminPolicy.ForwardAuthScheme,
            roles: ["GovernanceAdmin", "TenantAdmin", "ClusterAdmin"]);
        capabilities.IsGovernance(forwardUnpermitted).ShouldBeFalse();
        capabilities.IsItAdmin(forwardUnpermitted).ShouldBeFalse();

        // ForwardAuth with explicit realm-allowed GovernanceAdmin succeeds for its tenant, while ClusterAdmin still fails
        var forwardPermitted = MakePrincipal(
            scheme: GatewayAdminPolicy.ForwardAuthScheme,
            allowedGatewayRoles: [GatewayRole.GovernanceAdmin, GatewayRole.GatewayAdmin],
            roles: ["GovernanceAdmin", "ClusterAdmin"]);
        capabilities.IsGovernance(forwardPermitted).ShouldBeTrue();
        capabilities.IsGovernance(forwardPermitted).ShouldBeFalse();
        capabilities.IsItAdmin(forwardPermitted).ShouldBeFalse();
    }

    [Fact]
    public async Task Tenant_taken_from_object_not_header()
    {
        var capabilities = new GovernanceCapabilities();

        // Caller is GovernanceAdmin in tenant-a, while header/context overrides ResolvedTenant to tenant-b
        var govA = MakePrincipal(roles: "GovernanceAdmin");
        var headerOverriddenCtx = MakeContext(govA, tenantSelectedByHeader: true);

        // Authorizing against objectTenant=tenant-b must fail even though ResolvedTenant (header) is tenant-b
        (await capabilities.CanClassifyAsync(headerOverriddenCtx, DomainContainer, CancellationToken.None)).ShouldBeFalse();

        // Authorizing against objectTenant=tenant-a succeeds because objectTenant matches caller's governance tenant
        (await capabilities.CanClassifyAsync(headerOverriddenCtx, DomainContainer, CancellationToken.None)).ShouldBeTrue();

        // Caller is GovernanceAdmin in tenant-b, while context ResolvedTenant is tenant-a
        var govB = MakePrincipal(roles: "GovernanceAdmin");
        var spoofedCtx = MakeContext(govB, tenantSelectedByHeader: true);
        (await capabilities.CanClassifyAsync(spoofedCtx, DomainContainer, CancellationToken.None)).ShouldBeFalse();
    }

    [Fact]
    public async Task It_alone_cannot_classify()
    {
        var capabilities = new GovernanceCapabilities();

        // TenantAdmin is IT admin, never governance/classifier/policy editor
        var tenantAdmin = MakePrincipal(roles: "TenantAdmin");
        var tenantAdminCtx = MakeContext(tenantAdmin);
        capabilities.IsItAdmin(tenantAdmin).ShouldBeTrue();
        capabilities.IsGovernance(tenantAdmin).ShouldBeFalse();
        capabilities.CanEditPolicy(tenantAdmin).ShouldBeFalse();
        (await capabilities.CanClassifyAsync(tenantAdminCtx, DomainContainer, CancellationToken.None)).ShouldBeFalse();

        // Canonical ClusterAdmin is IT admin across tenants, NEVER governance/classifier/policy editor
        var clusterAdmin = MakePrincipal(roles: "ClusterAdmin");
        var clusterAdminCtx = MakeContext(clusterAdmin);
        capabilities.IsItAdmin(clusterAdmin).ShouldBeTrue();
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
