namespace Autheris.Application.Security;

using System;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Security;

/// <summary>
/// The named control-plane privileges: who may do what outside the data plane. Every decision is expressed on typed
/// <see cref="GatewayRole"/> values (realm role allowlist applies, prefixed role values grant nothing, a ForwardAuth identity is never the
/// gateway administrator) or on <see cref="GatewayAdminPolicy"/>. Code outside the security layer calls a named decision here instead of
/// checking roles inline, so "who may do X" is answered by this table and the ASP.NET policies in <c>GatewayPolicies</c>.
/// </summary>
public static class ControlPlanePrivileges
{
    private static readonly GatewayRoleEvaluator Roles = new();

    /// <summary>
    /// A global governance administrator: the <see cref="GatewayRole.GovernanceAdmin"/> role or the gateway administrator. Wildcard CDC
    /// subscriptions and query-analysis administration need it.
    /// </summary>
    public static bool IsGlobalGovernanceAdministrator(ClaimsPrincipal? principal) =>
        principal is not null &&
        (Roles.HasRole(principal, GatewayRole.GovernanceAdmin) || GatewayAdminPolicy.IsGatewayAdmin(principal));

    /// <summary>The governance administrator view (grant lists, manual column classification as ADMIN): gateway or governance administrator.</summary>
    public static bool IsGovernanceAdministrator(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.IsGatewayAdmin || caller.HasRole(GatewayRole.GovernanceAdmin);
    }

    /// <summary>The security auditor (read-only governance views).</summary>
    public static bool IsSecurityAuditor(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.SecurityAuditor);
    }

    /// <summary>
    /// May read access explanations, decision traces and effective access of other subjects: governance administrator or security auditor.
    /// </summary>
    public static bool MayReadGovernanceExplanations(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.GovernanceAdmin) || caller.HasRole(GatewayRole.SecurityAuditor);
    }

    /// <summary>May inspect the effective virtual filters of a subject: filter administrator, governance administrator or security auditor.</summary>
    public static bool MayInspectEffectiveFilters(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.FilterAdmin) || caller.HasRole(GatewayRole.GovernanceAdmin) || caller.HasRole(GatewayRole.SecurityAuditor);
    }

    /// <summary>May read virtual filters and profiles: filter administrator, filter sync identity, governance administrator or security auditor.</summary>
    public static bool MayReadVirtualFilters(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.FilterAdmin) || caller.HasRole(GatewayRole.FilterSync) ||
               caller.HasRole(GatewayRole.GovernanceAdmin) || caller.HasRole(GatewayRole.SecurityAuditor);
    }

    /// <summary>May dry-run a virtual-filter repository sync: filter sync identity or filter administrator.</summary>
    public static bool MayDryRunVirtualFilterSync(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.FilterSync) || caller.HasRole(GatewayRole.FilterAdmin);
    }

    /// <summary>May apply a virtual-filter repository sync: the filter sync identity; a forced sync additionally needs the filter administrator.</summary>
    public static bool MayApplyVirtualFilterSync(SecurityPrincipalContext caller, bool force)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.FilterSync) && (!force || caller.HasRole(GatewayRole.FilterAdmin));
    }

    /// <summary>The data-product roles of a REST caller. Both product roles are explicit-only: no role implies them, the gateway administrator included.</summary>
    public static DataProductRoles DataProductRolesOf(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return new DataProductRoles(
            caller.HasRole(GatewayRole.DataProductAdmin),
            caller.HasRole(GatewayRole.DataProductSync),
            caller.HasRole(GatewayRole.SecurityAuditor));
    }

    /// <summary>May publish OpenAPI schemas into the catalog: governance administrator or schema publisher.</summary>
    public static bool MayPublishSchemas(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return Roles.HasGovernanceAdminRole(principal) ||
               Roles.HasAnyRole(principal, [GatewayRole.GovernanceAdmin, GatewayRole.SchemaPublisher]);
    }

    /// <summary>May see full semantic metric definitions: governance administrator or dbt administrator.</summary>
    public static bool MaySeeMetricDefinitions(ClaimsPrincipal? principal) =>
        principal is not null &&
        (Roles.HasRole(principal, GatewayRole.GovernanceAdmin) ||
         CallerScopeResolver.HoldsGovernanceAdminRole(principal) ||
         Roles.HasRole(principal, GatewayRole.DbtAdmin));
}

/// <summary>The data-product roles of a caller (see <see cref="ControlPlanePrivileges.DataProductRolesOf"/>).</summary>
public readonly record struct DataProductRoles(bool IsProductAdmin, bool IsProductSync, bool IsSecurityAuditor);
