namespace Autheris.Application.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Identity;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;

/// <summary>
/// Canonical RBAC evaluator implementing the role hierarchy and explicit role checks.
/// </summary>
public sealed class GatewayRoleEvaluator(IIdentityRealmRegistry? realmRegistry = null) : IGatewayRoleEvaluator
{
    private readonly IIdentityRealmRegistry? _realmRegistry = realmRegistry;
    public bool HasRole(ClaimsPrincipal? principal, GatewayRole role)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var effectiveRoles = GetEffectiveRoles(principal);
        foreach (var effective in effectiveRoles)
        {
            if (effective.Implies(role))
            {
                return true;
            }
        }

        return false;
    }

    public bool HasRole(ClaimsPrincipal? principal, string roleName)
    {
        if (string.IsNullOrWhiteSpace(roleName) || principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        if (GatewayRoleExtensions.TryParseGlobalRole(roleName, out var parsedRole))
        {
            return HasRole(principal, parsedRole);
        }

        return HasExactRole(principal, roleName);
    }

    public bool HasAnyRole(ClaimsPrincipal? principal, IEnumerable<GatewayRole> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);

        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var effectiveRoles = GetEffectiveRoles(principal);
        foreach (var required in roles)
        {
            foreach (var effective in effectiveRoles)
            {
                if (effective.Implies(required))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public bool HasAnyRole(ClaimsPrincipal? principal, IEnumerable<string> roleNames)
    {
        ArgumentNullException.ThrowIfNull(roleNames);

        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        foreach (var name in roleNames)
        {
            if (HasRole(principal, name))
            {
                return true;
            }
        }

        return false;
    }

    public bool HasExactRole(ClaimsPrincipal? principal, string roleName)
    {
        if (string.IsNullOrWhiteSpace(roleName) || principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        bool isForwardAuth = IsForwardAuthPrincipal(principal);
        bool hasAllowed = TryGetAllowedGatewayRoles(principal, _realmRegistry, out var allowedRoles);
        if (!IsTargetRoleAllowed(roleName, isForwardAuth, hasAllowed, allowedRoles))
        {
            return false;
        }

        foreach (var raw in principal.GetUserRoles())
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (isForwardAuth && GatewayAdminPolicy.IsGatewayAdminRole(raw))
            {
                continue;
            }

            if (hasAllowed &&
                GatewayRoleExtensions.TryParseGatewayRoleValue(raw, out var rawGatewayRole) &&
                !allowedRoles.Contains(rawGatewayRole))
            {
                continue;
            }

            // Prefixed values ("x:Role") grant nothing.
            if (RoleValueMatches(raw, roleName))
            {
                return true;
            }
        }

        return principal.IsInRole(roleName);
    }

    public bool HasAnyExactRole(ClaimsPrincipal? principal, IEnumerable<string> roleNames)
    {
        ArgumentNullException.ThrowIfNull(roleNames);

        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        foreach (var name in roleNames)
        {
            if (HasExactRole(principal, name))
            {
                return true;
            }
        }

        return false;
    }

    public IReadOnlySet<GatewayRole> GetEffectiveRoles(ClaimsPrincipal? principal)
    {
        var result = new HashSet<GatewayRole>();
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return result;
        }

        bool isForwardAuth = IsForwardAuthPrincipal(principal);
        bool hasAllowed = TryGetAllowedGatewayRoles(principal, _realmRegistry, out var allowedRoles);

        foreach (var raw in principal.GetUserRoles())
        {
            // The strict parser rejects prefixed values ("x:Role", ":GatewayAdmin", "*:Consumer"), so they grant nothing.
            if (!GatewayRoleExtensions.TryParseGlobalRole(raw, out var globalRole) || globalRole.IsExplicitOnly())
            {
                continue;
            }

            if (isForwardAuth && globalRole == GatewayRole.GatewayAdmin)
            {
                continue;
            }

            if (hasAllowed && !allowedRoles.Contains(globalRole))
            {
                continue;
            }

            result.Add(globalRole);
        }

        return result;
    }

    public bool HasGovernanceAdminRole(ClaimsPrincipal? principal) =>
        HasTenantBoundRole(principal, nameof(GatewayRole.GovernanceAdmin), _realmRegistry);

    /// <summary>
    /// Evaluates whether the principal explicitly holds <paramref name="roleName"/> as an unprefixed role value (aliases included);
    /// prefixed values ("x:Role") never match.
    /// </summary>
    public static bool HasTenantBoundRole(ClaimsPrincipal? principal, string roleName) =>
        HasTenantBoundRole(principal, roleName, null);

    public static bool HasTenantBoundRole(
        ClaimsPrincipal? principal,
        string roleName,
        IIdentityRealmRegistry? realmRegistry)
    {
        if (principal?.Identity?.IsAuthenticated != true || string.IsNullOrWhiteSpace(roleName))
        {
            return false;
        }

        bool isForwardAuth = IsForwardAuthPrincipal(principal);
        bool hasAllowed = TryGetAllowedGatewayRoles(principal, realmRegistry, out var allowedRoles);
        if (!IsTargetRoleAllowed(roleName, isForwardAuth, hasAllowed, allowedRoles))
        {
            return false;
        }

        foreach (var raw in principal.GetUserRoles())
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (isForwardAuth && GatewayAdminPolicy.IsGatewayAdminRole(raw))
            {
                continue;
            }

            if (RoleValueMatches(raw, roleName))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTargetRoleAllowed(string roleName, bool isForwardAuth, bool hasAllowed, HashSet<GatewayRole> allowedRoles)
    {
        if (GatewayRoleExtensions.TryParseGatewayRoleValue(roleName, out var targetRole))
        {
            return !(isForwardAuth && targetRole == GatewayRole.GatewayAdmin) &&
                   (!hasAllowed || allowedRoles.Contains(targetRole));
        }

        return !hasAllowed;
    }

    /// <summary>
    /// True when the unprefixed raw role value names <paramref name="roleName"/>: gateway roles compare by role (so the
    /// ClusterAdmin, TenantAdmin and PlatformAdmin aliases match GatewayAdmin), other names compare case-insensitively.
    /// </summary>
    private static bool RoleValueMatches(string raw, string roleName)
    {
        var trimmed = raw.Trim();
        if (trimmed.Contains(':', StringComparison.Ordinal))
        {
            return false;
        }

        if (GatewayRoleExtensions.TryParseGatewayRoleValue(roleName, out var target) &&
            GatewayRoleExtensions.TryParseGatewayRoleValue(trimmed, out var held))
        {
            return held == target;
        }

        return string.Equals(trimmed, roleName.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsForwardAuthPrincipal(ClaimsPrincipal principal) =>
        principal.Identities.Any(i =>
            i.IsAuthenticated &&
            string.Equals(i.AuthenticationType, GatewayAdminPolicy.ForwardAuthScheme, StringComparison.OrdinalIgnoreCase));

    internal static bool TryGetAllowedGatewayRoles(
        ClaimsPrincipal principal,
        IIdentityRealmRegistry? realmRegistry,
        out HashSet<GatewayRole> allowedRoles)
    {
        bool hasClaim = RoleResolutionClaims.TryReadAllowedGatewayRoles(principal, out var fromClaim);
        bool hasRealm = false;
        IReadOnlySet<GatewayRole>? fromRealm = null;

        if (realmRegistry is not null)
        {
            var realmId = principal.FindFirst("autheris:realm")?.Value;
            if (!string.IsNullOrWhiteSpace(realmId))
            {
                hasRealm = true;
                fromRealm = realmRegistry.GetRealm(realmId)?.AllowedGatewayRoles;
            }
        }

        if (hasClaim && hasRealm)
        {
            allowedRoles = new HashSet<GatewayRole>(fromClaim);
            if (fromRealm is null)
            {
                allowedRoles.Clear();
            }
            else
            {
                allowedRoles.IntersectWith(fromRealm);
            }

            return true;
        }

        if (hasClaim)
        {
            allowedRoles = fromClaim;
            return true;
        }

        if (hasRealm)
        {
            allowedRoles = fromRealm is null ? [] : new HashSet<GatewayRole>(fromRealm);
            return true;
        }

        allowedRoles = [];
        return false;
    }
}
