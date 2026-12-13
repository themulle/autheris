namespace Autheris.Application.Catalog.Services;

using System;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

/// <summary>Caller class of a catalog request, decided by <see cref="CallerScopeResolver"/>.</summary>
public enum CallerScope
{
    /// <summary>No usable principal (missing, unauthenticated or no SID): nothing is visible.</summary>
    None = 0,

    /// <summary>GatewayAdmin: the whole catalog.</summary>
    Global,

    /// <summary>GovernanceAdmin, the catalog owner: the whole physical catalog metadata.</summary>
    CatalogOwner,

    /// <summary>Authenticated caller without an administrator class: consent path only.</summary>
    Subject = 4
}

/// <summary>
/// The only place that decides the caller class of every catalog channel (REST service, MCP tools and resources,
/// <c>invoke_api</c>, GraphQL). The decision comes from the authenticated <see cref="ClaimsPrincipal"/> only; it never reads
/// <c>RequestContext.Roles</c> (string-matched role lists).
/// </summary>
public static class CallerScopeResolver
{
    /// <summary>The caller class of <paramref name="user"/>.</summary>
    public static CallerScope Resolve(ClaimsPrincipal? user)
    {
        if (user?.Identity?.IsAuthenticated != true)
        {
            return CallerScope.None;
        }

        // the no-SID rule lives here only. A principal without a SID (a name-only synthetic identity) is never a catalog
        // caller of any class; every real authentication path (cert, ForwardAuth, Basic, API key, JWT) carries one.
        if (user.GetUserSid() == null)
        {
            return CallerScope.None;
        }

        // Excludes forward-auth identities and prefixed role values.
        if (GatewayAdminPolicy.IsGatewayAdmin(user))
        {
            return CallerScope.Global;
        }

        return HoldsGovernanceAdminRole(user) ? CallerScope.CatalogOwner : CallerScope.Subject;
    }

    /// <summary>True when the caller class may list administrator metadata such as data sources.</summary>
    public static bool IsAdminView(CallerScope scope) => scope is CallerScope.Global or CallerScope.CatalogOwner;

    /// <summary>True when the principal holds the unprefixed GovernanceAdmin role.</summary>
    public static bool HoldsGovernanceAdminRole(ClaimsPrincipal? user)
    {
        if (user is null)
        {
            return false;
        }

        foreach (var raw in user.GetUserRoles())
        {
            if (GatewayRoleExtensions.TryParseGlobalRole(raw, out var parsed) && parsed == GatewayRole.GovernanceAdmin)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The 403 text for a data-source listing.</summary>
    public static string DatasourceListingDenial(ClaimsPrincipal? user, CallerScope scope) =>
        "Listing data sources requires a governance administrator.";
}
