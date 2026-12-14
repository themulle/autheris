namespace Autheris.Domain.Security;

using System;
using System.Linq;
using System.Security.Claims;

/// <summary>
/// Single definition of "gateway administrator" (<see cref="GatewayRole.GatewayAdmin"/> or one of its legacy alias names). Prefixed role
/// values (<c>x:GatewayAdmin</c>) grant nothing, and identities asserted by ForwardAuth proxy headers are never gateway administrators.
/// </summary>
public static class GatewayAdminPolicy
{
    /// <summary>Authentication type / scheme name of the ForwardAuth handler.</summary>
    public const string ForwardAuthScheme = "ForwardAuth";

    public static bool IsGatewayAdmin(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        if (principal.Identities.Any(i => i.IsAuthenticated &&
                                          string.Equals(i.AuthenticationType, ForwardAuthScheme, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        if (Autheris.Domain.Identity.RoleResolutionClaims.TryReadAllowedGatewayRoles(principal, out var allowedGatewayRoles) &&
            !allowedGatewayRoles.Contains(GatewayRole.GatewayAdmin))
        {
            return false;
        }

        return principal.Claims
            .Where(c => c.Type == ClaimTypes.Role || c.Type == "role" || c.Type == "roles")
            .Any(c => IsGatewayAdminRole(c.Value));
    }

    /// <summary>True for the unprefixed role name GatewayAdmin or one of its alias names (case-insensitive); a prefixed value is never an admin role.</summary>
    public static bool IsGatewayAdminRole(string? role)
    {
        var name = role?.Trim();
        return !string.IsNullOrEmpty(name) && !name.Contains(':', StringComparison.Ordinal)
            && (string.Equals(name, nameof(GatewayRole.GatewayAdmin), StringComparison.OrdinalIgnoreCase)
                || GatewayRoleExtensions.GatewayAdminAliases.Contains(name, StringComparer.OrdinalIgnoreCase));
    }
}
