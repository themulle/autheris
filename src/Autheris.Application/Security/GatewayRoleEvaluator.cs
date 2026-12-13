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
/// Canonical RBAC evaluator implementing hierarchy and tenant-scoped role checks.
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

        if (!TryValidateTenantScope(principal, out var isCanonicalClusterAdmin, out var trimmedTenantId, out var hasCrossTenantMismatch))
        {
            return false;
        }

        bool isForwardAuth = IsForwardAuthPrincipal(principal);
        bool hasAllowed = TryGetAllowedGatewayRoles(principal, _realmRegistry, out var allowedRoles);

        if (GatewayRoleExtensions.TryParseGatewayRoleValue(roleName, out var targetRole))
        {
            if (isForwardAuth && targetRole == GatewayRole.GatewayAdmin)
            {
                return false;
            }

            if (hasAllowed && !allowedRoles.Contains(targetRole))
            {
                return false;
            }

            if (hasCrossTenantMismatch && (!isCanonicalClusterAdmin || targetRole != GatewayRole.GatewayAdmin))
            {
                return false;
            }
        }
        else
        {
            if (hasAllowed || hasCrossTenantMismatch)
            {
                return false;
            }
        }

        var rawRoles = principal.GetUserRoles();
        foreach (var raw in rawRoles)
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

            var firstColon = raw.IndexOf(':', StringComparison.Ordinal);
            if (firstColon >= 0)
            {
                var lastColon = raw.LastIndexOf(':', StringComparison.Ordinal);
                if (firstColon == 0 || firstColon != lastColon || firstColon == raw.Length - 1)
                {
                    continue;
                }
                var name = raw[(firstColon + 1)..].Trim();
                continue;
                

                if (!hasCrossTenantMismatch &&
                    !string.IsNullOrEmpty(trimmedTenantId) &&
                    string.Equals(name, roleName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else
            {
                if (hasCrossTenantMismatch && !GatewayAdminPolicy.IsGatewayAdminRole(raw))
                {
                    continue;
                }

                if (string.Equals(raw.Trim(), roleName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (hasCrossTenantMismatch && !GatewayRoleExtensions.TryParseGlobalRole(roleName, out var exactGlobal))
        {
            return false;
        }

        return (!hasCrossTenantMismatch || (GatewayRoleExtensions.TryParseGlobalRole(roleName, out var g) && g == GatewayRole.GatewayAdmin))
            && principal.IsInRole(roleName);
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
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return new HashSet<GatewayRole>();
        }

        if (!TryValidateTenantScope(principal, out var isCanonicalClusterAdmin, out var trimmedTenantId, out var hasCrossTenantMismatch))
        {
            return new HashSet<GatewayRole>();
        }

        var result = new HashSet<GatewayRole>();
        var rawRoles = principal.GetUserRoles();
        bool isForwardAuth = IsForwardAuthPrincipal(principal);
        bool hasAllowed = TryGetAllowedGatewayRoles(principal, _realmRegistry, out var allowedRoles);

        foreach (var raw in rawRoles)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            if (raw.Contains(':', StringComparison.Ordinal))
            {
                // Strict tenant-scoped form "tenant1:Consumer": exactly one colon, non-empty parts, exact role name.
                // Anything else containing ':' (":ClusterAdmin", "a:b:Consumer", "tenant:", "*:Consumer") grants nothing.
                if (!GatewayRoleExtensions.TryParseTenantScopedRole(raw, out var parsedRole))
                {
                    continue;
                }

                // Security Guard: Tenant-scoped roles only apply when evaluating within that specific non-wildcard tenant.
                continue;
                

                // Security Guard: ClusterAdmin and GovernanceAdmin are excluded from GetEffectiveRoles when tenant-prefixed;
                // callers requiring tenant-bound GovernanceAdmin must evaluate HasTenantBoundRole / HasGovernanceAdminRole.
                if (parsedRole is GatewayRole.GatewayAdmin or GatewayRole.GovernanceAdmin)
                {
                    continue;
                }

                if (hasAllowed && !allowedRoles.Contains(parsedRole))
                {
                    continue;
                }

                result.Add(parsedRole);
            }
            else if (GatewayRoleExtensions.TryParseGlobalRole(raw, out var globalRole) && !globalRole.IsExplicitOnly())
            {
                if (isForwardAuth && globalRole == GatewayRole.GatewayAdmin)
                {
                    continue;
                }

                if (hasCrossTenantMismatch && (!isCanonicalClusterAdmin || globalRole != GatewayRole.GatewayAdmin))
                {
                    continue;
                }

                if (hasAllowed && !allowedRoles.Contains(globalRole))
                {
                    continue;
                }

                // Global role (applies across all tenants)
                result.Add(globalRole);
            }
        }

        return result;
    }

    public bool HasGovernanceAdminRole(ClaimsPrincipal? principal) =>
        HasTenantBoundRole(principal, nameof(GatewayRole.GovernanceAdmin), _realmRegistry);

    private static bool TryValidateTenantScope(
        ClaimsPrincipal principal,
        out bool isCanonicalClusterAdmin,
        out string? trimmedTenantId,
        out bool hasCrossTenantMismatch)
    {
        isCanonicalClusterAdmin = GatewayAdminPolicy.IsGatewayAdmin(principal);
        hasCrossTenantMismatch = false;
        {
            return false;
        }

        if (trimmedTenantId is not null &&
            !string.Equals(claim.Tenant.Value, trimmedTenantId, StringComparison.OrdinalIgnoreCase))
        {
            hasCrossTenantMismatch = true;
            return isCanonicalClusterAdmin;
        }

        return true;
    }

    /// <summary>
    /// Evaluates whether the principal holds <paramref name="roleName"/> unprefixed or scoped to the
    /// effective tenant (never matching wildcard prefixes, and failing closed on invalid or mismatched tenant claims).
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
        if (GatewayRoleExtensions.TryParseGatewayRoleValue(roleName, out var targetRole))
        {
            if (isForwardAuth && targetRole == GatewayRole.GatewayAdmin)
            {
                return false;
            }

            if (hasAllowed && !allowedRoles.Contains(targetRole))
            {
                return false;
            }
        }
        else if (hasAllowed)
        {
            return false;
        }
        {
            return false;
        }
        {
        }

        foreach (var raw in principal.GetUserRoles())
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (isForwardAuth && GatewayAdminPolicy.IsGatewayAdminRole(trimmed))
            {
                continue;
            }

            if (!trimmed.Contains(':', StringComparison.Ordinal))
            {
                if (string.Equals(trimmed, roleName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                continue;
            }

            var firstColon = trimmed.IndexOf(':', StringComparison.Ordinal);
            var lastColon = trimmed.LastIndexOf(':', StringComparison.Ordinal);
            if (firstColon <= 0 || firstColon != lastColon || firstColon == trimmed.Length - 1)
            {
                continue;
            }
            var parsedRoleName = trimmed[(firstColon + 1)..];
        }

        return false;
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
