namespace Autheris.Application.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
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

    /// <summary>
    /// The gateway administrator: gateway-wide side effects (schema reload, bucket scopes, token revocation of others, plan and simulation
    /// administration). Never through ForwardAuth; prefixed role values grant nothing (<see cref="GatewayAdminPolicy"/>).
    /// </summary>
    public static bool IsGatewayAdministrator(ClaimsPrincipal? principal) => GatewayAdminPolicy.IsGatewayAdmin(principal);

    /// <summary>
    /// May hold a configured role gate (catalog discovery, governed procedures): the caller holds one of <paramref name="requiredRoles"/>
    /// as a role claim value (case-insensitive) or through <see cref="ClaimsPrincipal.IsInRole"/>. Blank entries grant nothing.
    /// </summary>
    public static bool HoldsAnyConfiguredRole(ClaimsPrincipal principal, IReadOnlyList<string> requiredRoles)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(requiredRoles);
        var callerRoles = principal.GetUserRoles();
        foreach (var required in requiredRoles)
        {
            if (!string.IsNullOrWhiteSpace(required) && (callerRoles.Contains(required) || principal.IsInRole(required)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>May read caller attributes and their pending changes: governance administrator, security auditor, filter administrator or caller-attribute approver.</summary>
    public static bool MayReadCallerAttributes(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasAnyRole(GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor, GatewayRole.FilterAdmin, GatewayRole.CallerAttributeApprover);
    }

    /// <summary>May propose or decide caller-attribute changes: governance administrator or caller-attribute approver.</summary>
    public static bool MayChangeCallerAttributes(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasAnyRole(GatewayRole.GovernanceAdmin, GatewayRole.CallerAttributeApprover);
    }

    /// <summary>Holds the caller-attribute approver role (four-eyes approval of attribute changes).</summary>
    public static bool IsCallerAttributeApprover(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.CallerAttributeApprover);
    }

    /// <summary>May simulate caller attributes for a subject: governance administrator or filter administrator.</summary>
    public static bool MaySimulateCallerAttributes(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasAnyRole(GatewayRole.GovernanceAdmin, GatewayRole.FilterAdmin);
    }

    /// <summary>May reveal clear-text attribute values in a simulation: the caller-attribute inspector.</summary>
    public static bool MayRevealSimulatedCallerAttributes(SecurityPrincipalContext caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.HasRole(GatewayRole.CallerAttributeInspector);
    }

    /// <summary>
    /// May run dbt imports that change global catalog state (manifest, run results, semantic manifest): governance administrator, gateway
    /// administrator or dbt administrator. A data owner role is not enough (no table ownership applies to these imports).
    /// </summary>
    public static bool MayRunDbtImports(ClaimsPrincipal? principal) =>
        principal is not null &&
        (Roles.HasRole(principal, GatewayRole.GovernanceAdmin) ||
         GatewayAdminPolicy.IsGatewayAdmin(principal) ||
         Roles.HasRole(principal, GatewayRole.DbtAdmin));

    /// <summary>Holds the dbt administrator role (dbt health and circuit-breaker operations next to the gateway administrator).</summary>
    public static bool IsDbtAdministrator(ClaimsPrincipal? principal) =>
        principal is not null && Roles.HasRole(principal, GatewayRole.DbtAdmin);

    /// <summary>Holds the typed governance administrator role (dbt governance import as data owner).</summary>
    public static bool HoldsGovernanceAdminRole(ClaimsPrincipal? principal) =>
        principal is not null && Roles.HasRole(principal, GatewayRole.GovernanceAdmin);

    /// <summary>May list and delete CDC webhook subscriptions of other subjects: governance administrator or gateway administrator role.</summary>
    public static bool MayAdministerCdcSubscriptions(ClaimsPrincipal? principal) =>
        principal is not null && Roles.HasAnyRole(principal, [GatewayRole.GovernanceAdmin, GatewayRole.GatewayAdmin]);

    /// <summary>May push CDC events: the CDC ingestion service identity, the gateway administrator or a governance administrator.</summary>
    public static bool MayIngestCdc(ClaimsPrincipal? principal) =>
        principal is not null &&
        (GatewayAdminPolicy.IsGatewayAdmin(principal) ||
         Roles.HasAnyRole(principal, [GatewayRole.CdcIngestionService, GatewayRole.GatewayAdmin, GatewayRole.GovernanceAdmin]));

    /// <summary>May see full semantic metric definitions: governance administrator or dbt administrator.</summary>
    public static bool MaySeeMetricDefinitions(ClaimsPrincipal? principal) =>
        principal is not null &&
        (Roles.HasRole(principal, GatewayRole.GovernanceAdmin) ||
         CallerScopeResolver.HoldsGovernanceAdminRole(principal) ||
         Roles.HasRole(principal, GatewayRole.DbtAdmin));
}

/// <summary>The data-product roles of a caller (see <see cref="ControlPlanePrivileges.DataProductRolesOf"/>).</summary>
public readonly record struct DataProductRoles(bool IsProductAdmin, bool IsProductSync, bool IsSecurityAuditor);
