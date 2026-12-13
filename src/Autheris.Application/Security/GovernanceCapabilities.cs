namespace Autheris.Application.Security;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Identity;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Enforces authoritative capability boundaries separating governance authority,
/// IT administration, and container ownership scope.
/// </summary>
public sealed class GovernanceCapabilities(
    IIdentityRealmRegistry? realmRegistry = null,
    IGovernanceDomainRepository? domainRepository = null,
    IDataProductRepository? productRepository = null) : IGovernanceCapabilities
{
    private readonly IIdentityRealmRegistry? _realmRegistry = realmRegistry;
    private readonly IGovernanceDomainRepository? _domainRepository = domainRepository;
    private readonly IDataProductRepository? _productRepository = productRepository;

    public bool IsGovernance(ClaimsPrincipal? principal) =>
        HasTenantBoundAdminRole(principal, GatewayRole.GovernanceAdmin);

    public bool IsItAdmin(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }
        {
            return false;
        }

        if (GatewayAdminPolicy.IsGatewayAdmin(principal) &&
            IsRealmRolePermitted(principal, GatewayRole.GatewayAdmin, requireExplicitWhenForwardAuth: true))
        {
            return true;
        }

        return HasTenantBoundAdminRole(principal, GatewayRole.GatewayAdmin);
    }

    public ValueTask<bool> IsOwnerMemberAsync(
        SecurityPrincipalContext principal,
        ContainerRef container,
        CancellationToken ct)
    {
        if (principal is null ||
            !principal.IsAuthenticated ||
            principal.TenantClaimInvalid ||
            principal.GroupResolutionStatus == GroupResolutionStatus.Degraded)
        {
            return ValueTask.FromResult(false);
        }

        if (!TenantMatchesPrincipalClaim(principal))
        {
            return ValueTask.FromResult(false);
        }

        return IsOwnerMemberCoreAsync(principal, container, ct);
    }

    public async ValueTask<bool> CanClassifyAsync(
        SecurityPrincipalContext principal,
        ContainerRef container,
        CancellationToken ct)
    {
        if (principal is null ||
            !principal.IsAuthenticated ||
            principal.TenantClaimInvalid)
        {
            return false;
        }

        if (IsGovernance(principal.Principal))
        {
            return true;
        }

        if (principal.GroupResolutionStatus == GroupResolutionStatus.Degraded ||
            !TenantMatchesPrincipalClaim(principal))
        {
            return false;
        }

        return await IsOwnerMemberCoreAsync(principal, container, ct).ConfigureAwait(false);
    }

    public bool CanEditPolicy(ClaimsPrincipal? principal) =>
        IsGovernance(principal);

    private async ValueTask<bool> IsOwnerMemberCoreAsync(
        SecurityPrincipalContext principal,
        ContainerRef container,
        CancellationToken ct)
    {
        if (container.Id == Guid.Empty || principal.GroupSids is null || principal.GroupSids.Count == 0)
        {
            return false;
        }

        Sid? ownerGroupSid = container.Kind switch
        {
            ContainerKind.Domain when _domainRepository is not null =>
                (await _domainRepository.GetAsync(container.Id, ct).ConfigureAwait(false))?.OwnerGroupSid,
            ContainerKind.DataProduct when _productRepository is not null =>
                await ResolveProductOwnerGroupSidAsync(container.Id, ct).ConfigureAwait(false),
            _ => null
        };

        return ownerGroupSid is { } sid &&
               !string.IsNullOrWhiteSpace(sid.Value) &&
               principal.GroupSids.Contains(sid);
    }

    private async ValueTask<Sid?> ResolveProductOwnerGroupSidAsync(Guid productId, CancellationToken ct)
    {
        if (_productRepository is null || productId == Guid.Empty)
        {
            return null;
        }

        var product = await _productRepository.GetProductByIdAsync(productId, ct).ConfigureAwait(false);
        return product?.OwnerGroupSid;
    }

    private static bool TenantMatchesPrincipalClaim(SecurityPrincipalContext principal)
    {
        if (principal.Principal is null)
        {
            return false;
        }
        {
            return false;
        }

        {
            return true;
        }

        if (principal.TenantSelectedByHeader)
        {
            return false;
        }

        return true;
    }

    private bool HasTenantBoundAdminRole(ClaimsPrincipal? principal, GatewayRole targetRole)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }
        {
            return false;
        }

        if (!IsRealmRolePermitted(principal, targetRole, requireExplicitWhenForwardAuth: true))
        {
            return false;
        }

        var roleName = targetRole.ToString();
        {
            return GatewayRoleEvaluator.HasTenantBoundRole(principal, roleName, _realmRegistry);
        }

        return HasExplicitTenantScopedRoleClaim(principal, targetRole);
    }

    private bool IsRealmRolePermitted(ClaimsPrincipal principal, GatewayRole targetRole, bool requireExplicitWhenForwardAuth)
    {
        bool isForwardAuth = GatewayRoleEvaluator.IsForwardAuthPrincipal(principal);
        if (isForwardAuth && targetRole == GatewayRole.GatewayAdmin)
        {
            return false;
        }

        if (GatewayRoleEvaluator.TryGetAllowedGatewayRoles(principal, _realmRegistry, out var allowedRoles))
        {
            return allowedRoles.Contains(targetRole);
        }

        return !requireExplicitWhenForwardAuth || !isForwardAuth;
    }

    private static bool HasExplicitTenantScopedRoleClaim(ClaimsPrincipal principal, GatewayRole targetRole)
    {
        foreach (var raw in principal.GetUserRoles())
        {
        }

        return false;
    }
}
