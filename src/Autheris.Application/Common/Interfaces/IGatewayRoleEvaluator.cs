namespace Autheris.Application.Common.Interfaces;

using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Security;

/// <summary>
/// K-K10: Single Source of Truth for Enterprise RBAC evaluation across the Gateway.
/// Resolves and evaluates effective roles considering hierarchy and tenant qualification.
/// </summary>
public interface IGatewayRoleEvaluator
{
    bool HasRole(ClaimsPrincipal? principal, GatewayRole role);
    bool HasRole(ClaimsPrincipal? principal, string roleName);
    bool HasAnyRole(ClaimsPrincipal? principal, IEnumerable<GatewayRole> roles);
    bool HasAnyRole(ClaimsPrincipal? principal, IEnumerable<string> roleNames);
    bool HasExactRole(ClaimsPrincipal? principal, string roleName);
    bool HasAnyExactRole(ClaimsPrincipal? principal, IEnumerable<string> roleNames);
    IReadOnlySet<GatewayRole> GetEffectiveRoles(ClaimsPrincipal? principal);
}
