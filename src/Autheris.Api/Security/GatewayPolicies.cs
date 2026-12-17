namespace Autheris.Api.Security;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security;
using System.Security.Claims;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Enterprise named authorization policies and RBAC integration.
/// Standardizes declarative policy attachment via <c>.RequireAuthorization(GatewayPolicies.GovernanceAdmin)</c>
/// and typed role requirements via <c>.RequireGatewayRole(GatewayRole.GovernanceAdmin)</c>.
/// </summary>
public static class GatewayPolicies
{

    public const string GovernanceAdmin = "GovernanceAdmin";
    public const string ItAdmin = nameof(ItAdmin);
    public const string AuditRead = nameof(AuditRead);
    public const string SchemaPublisher = "SchemaPublisher";

    /// <summary>Prometheus scrape endpoint; any authenticated user is not enough.</summary>
    public const string MetricsScrape = "MetricsScrape";

    // Declarative endpoint authorization policies
    public const string AdminOnly = "AdminOnly";
    public const string AuthenticatedCaller = "AuthenticatedCaller";
    public const string MetricsScraper = "MetricsScraper";
    public const string McpCaller = nameof(McpCaller);
    public const string UsageAdmin = "UsageAdmin";
    public const string CatalogRead = "CatalogRead";
    public const string CatalogReadAdmin = "CatalogReadAdmin";
    public const string ConsentRead = "ConsentRead";
    public const string ConsentDecide = "ConsentDecide";
    public const string GrantRevoke = "GrantRevoke";
    public const string GrantVerify = "GrantVerify";
    public const string GrantRecordVerify = "GrantRecordVerify";
    public const string CatalogArtifactUploader = "CatalogArtifactUploader";
    public const string CallerAttributeRead = "CallerAttributeRead";
    public const string CallerAttributeApprove = "CallerAttributeApprove";
    public const string CallerAttributeSimulate = "CallerAttributeSimulate";
    public const string VirtualFilterRead = "VirtualFilterRead";
    public const string VirtualFilterWrite = "VirtualFilterWrite";
    public const string VirtualFilterApprove = "VirtualFilterApprove";
    public const string FilterAdmin = "FilterAdmin";
    public const string VirtualFilterSyncPlan = "VirtualFilterSyncPlan";
    public const string EffectiveFilterInspect = "EffectiveFilterInspect";
    public const string ProductAccess = "ProductAccess";
    public const string ProductSync = "ProductSync";
    public const string DeputySync = "DeputySync";
    public const string OpenApiPublish = "OpenApiPublish";
    public const string ProfileAdmin = "ProfileAdmin";
    public const string ProfileRead = "ProfileRead";
    public const string SqlEndpointRegister = "SqlEndpointRegister";
    public const string SunsettingRead = "SunsettingRead";
    public const string SunsettingEvaluate = "SunsettingEvaluate";
    public const string ComplianceCertificateRead = "ComplianceCertificateRead";

    /// <summary>
    /// Security review: SCIM provisioning endpoints. Authenticates only with the SCIM secret scheme and requires the
    /// dedicated provisioner role (a SCIM secret holder is not a GatewayAdmin).
    /// </summary>
    public const string Scim = "Scim";
    public const string ScimProvisionerRole = "SCIM_PROVISIONER";

    public static readonly string[] GovernanceAdminRoles = ["GovernanceAdmin"];
    public static readonly string[] ItAdminRoles = ["GatewayAdmin"];
    public static readonly string[] AuditReadRoles = ["GovernanceAdmin", "SecurityAuditor"];
    public static readonly string[] SchemaPublisherRoles = ["SchemaPublisher", "GovernanceAdmin", "GatewayAdmin"];
    public static readonly string[] MetricsScrapeRoles = [nameof(GatewayRole.MetricsScraper)];

    public static readonly string[] AdminOnlyRoles = ["GovernanceAdmin", "GatewayAdmin"];
    public static readonly string[] McpCallerRoles = ["Consumer", "SchemaPublisher", "SecurityAuditor", "GovernanceAdmin", "GatewayAdmin"];
    public static readonly string[] UsageAdminRoles = ["GatewayAdmin"];
    public static readonly string[] ScimProvisionerRoles = [ScimProvisionerRole];
    public static readonly string[] CatalogArtifactUploaderRoles = ["CatalogArtifactUploader"];
    public static readonly string[] CallerAttributeReadRoles = ["GovernanceAdmin", "SecurityAuditor", "FilterAdmin", "CallerAttributeApprover"];
    public static readonly string[] CallerAttributeApproveRoles = ["GovernanceAdmin", "CallerAttributeApprover"];
    public static readonly string[] CallerAttributeSimulateRoles = ["GovernanceAdmin", "FilterAdmin"];
    public static readonly string[] VirtualFilterReadRoles = ["FilterAdmin", "FilterSync", "GovernanceAdmin", "SecurityAuditor"];
    public static readonly string[] VirtualFilterWriteRoles = ["FilterAdmin", "GovernanceAdmin"];
    public static readonly string[] VirtualFilterApproveRoles = ["GovernanceAdmin"];
    public static readonly string[] FilterAdminRoles = ["FilterAdmin"];
    public static readonly string[] VirtualFilterSyncPlanRoles = ["FilterSync", "FilterAdmin"];
    public static readonly string[] EffectiveFilterInspectRoles = ["FilterAdmin", "GovernanceAdmin", "SecurityAuditor"];
    public static readonly string[] ProductSyncRoles = ["DataProductSync"];
    public static readonly string[] DeputySyncRoles = ["DeputySync", "GovernanceAdmin"];
    public static readonly string[] OpenApiPublishRoles = ["GovernanceAdmin", "SchemaPublisher", "GatewayAdmin"];
    public static readonly string[] ProfileAdminRoles = ["GovernanceAdmin"];
    public static readonly string[] ProfileReadRoles = ["GatewayAdmin", "GovernanceAdmin", "SecurityAuditor"];
    public static readonly string[] SunsettingReadRoles = ["GovernanceAdmin", "SchemaPublisher", "GatewayAdmin"];
    public static readonly string[] SunsettingEvaluateRoles = ["GovernanceAdmin", "SchemaPublisher", "Consumer", "GatewayAdmin"];
    public static readonly string[] ComplianceCertificateReadRoles = ["GovernanceAdmin", "GatewayAdmin", "SecurityAuditor"];

    /// <summary>
    /// Checks whether the principal satisfies the strongly-typed GatewayRole requirement with the role hierarchy (for example GatewayAdmin
    /// implies SecurityAuditor). Prefixed role values grant nothing, and GatewayAdmin is never accepted from ForwardAuth.
    /// </summary>
    public static bool HasRole(ClaimsPrincipal? principal, GatewayRole role)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        foreach (var granted in SecurityPrincipalContext.BuildRoles(principal))
        {
            if (GatewayRoleExtensions.TryParseGlobalRole(granted, out var parsed) &&
                (role.IsExplicitOnly() ? parsed == role : parsed.Implies(role)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Checks whether the request principal satisfies the strongly-typed GatewayRole requirement.</summary>
    public static bool HasRequestRole(HttpContext context, GatewayRole role)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.User?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        return (TryGetSecurityContext(context, out var security) && security.HasRole(role)) || HasRole(context.User, role);
    }

    /// <summary>Named privilege: a governance administrator that is not the gateway administrator.</summary>
    public static bool IsGovernanceAdminOnly(ClaimsPrincipal? principal)
        => principal != null
           && !GatewayAdminPolicy.IsGatewayAdmin(principal)
           && HasRole(principal, GatewayRole.GovernanceAdmin);

    /// <summary>Named privilege: a governance administrator that is not the gateway administrator, evaluated on the request's security context.</summary>
    public static bool IsRequestGovernanceAdminOnly(HttpContext context)
        => context != null
           && !GatewayAdminPolicy.IsGatewayAdmin(context.User)
           && HasRequestRole(context, GatewayRole.GovernanceAdmin);

    /// <summary>Named privilege: approver of human-in-the-loop tickets and step-up approvals (governance administrator).</summary>
    public static bool IsApprover(ClaimsPrincipal? principal)
        => HasRole(principal, GatewayRole.GovernanceAdmin);

    /// <summary>Named privilege: approver (governance administrator), evaluated on the request's security context.</summary>
    public static bool IsRequestApprover(HttpContext context)
        => HasRequestRole(context, GatewayRole.GovernanceAdmin);

    /// <summary>Checks whether the principal satisfies any of the strongly-typed GatewayRoles.</summary>
    public static bool HasAnyRole(ClaimsPrincipal? principal, IEnumerable<GatewayRole> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);
        foreach (var role in roles)
        {
            if (HasRole(principal, role))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Checks whether the request principal satisfies any of the strongly-typed GatewayRoles.</summary>
    public static bool HasAnyRequestRole(HttpContext context, IReadOnlyList<GatewayRole> roles)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(roles);
        foreach (var role in roles)
        {
            if (HasRequestRole(context, role))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True when the principal carries any of the given roles by exact name (no hierarchy). Gateway role names (and their aliases) are
    /// matched on the canonical role set (no ForwardAuth GatewayAdmin, prefixed values grant nothing); other names through the role claims.
    /// </summary>
    public static bool HasAnyRole(ClaimsPrincipal? principal, IReadOnlyList<string> roles)
    {
        ArgumentNullException.ThrowIfNull(roles);
        if (principal?.Identity?.IsAuthenticated != true || roles.Count == 0)
        {
            return false;
        }

        return HasAnyExactRole(SecurityPrincipalContext.BuildRoles(principal), roles);
    }

    /// <summary>True when the request principal carries any of the given roles by exact name (see <see cref="HasAnyRole(ClaimsPrincipal?, IReadOnlyList{string})"/>).</summary>
    public static bool HasAnyRequestRole(HttpContext context, IReadOnlyList<string> roles)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(roles);
        if (roles.Count == 0 || context.User?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        return HasAnyRole(context.User, roles) || (TryGetSecurityContext(context, out var security) && HasAnyExactRole(security.Roles, roles));
    }

    private static bool HasAnyExactRole(IReadOnlySet<string> granted, IReadOnlyList<string> roles)
    {
        foreach (var roleName in roles)
        {
            if (string.IsNullOrWhiteSpace(roleName) || roleName.Contains(':', StringComparison.Ordinal))
            {
                continue;
            }

            if (granted.Contains(GatewayRoleExtensions.CanonicalName(roleName) ?? roleName.Trim()))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Fluent extension method registering all named gateway policies and the authenticated-user fallback policy.
    /// </summary>
    public static AuthorizationOptions AddGatewayAuthorizationPolicies(this AuthorizationOptions options)
    {
        Configure(options);
        return options;
    }

    /// <summary>
    /// Registers all named gateway policies and the authenticated-user fallback policy.
    /// </summary>
    public static void Configure(AuthorizationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Endpoints without explicit metadata require an authenticated user.
        options.FallbackPolicy = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .Build();

        options.AddPolicy(GovernanceAdmin, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(AllowsGovernanceAdmin));
        options.AddPolicy(ItAdmin, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(AllowsItAdmin));
        options.AddPolicy(AuditRead, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(AllowsAuditRead));
        AddSecurityRolePolicy(options, SchemaPublisher, [GatewayRole.SchemaPublisher]);
        options.AddPolicy(MetricsScrape, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => GatewayAdminPolicy.IsGatewayAdmin(ctx.User) || HasAnyRole(ctx.User, MetricsScrapeRoles)));

        options.AddPolicy(AdminOnly, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => AllowsGovernanceAdmin(ctx) || AllowsItAdmin(ctx)));
        options.AddPolicy(MetricsScraper, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => GatewayAdminPolicy.IsGatewayAdmin(ctx.User) || HasAnyRole(ctx.User, MetricsScrapeRoles)));
        options.AddPolicy(UsageAdmin, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(AllowsItAdmin));
        options.AddPolicy(AuthenticatedCaller, policy => policy.RequireAuthenticatedUser());
        AddSecurityRolePolicy(options, McpCaller, [GatewayRole.Consumer]);
        options.AddPolicy(CatalogRead, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ExternalApiPermissions.AllowsCatalogRead(ctx.User)));
        options.AddPolicy(CatalogReadAdmin, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ExternalApiPermissions.AllowsCatalogReadAdmin(ctx.User)));
        options.AddPolicy(ConsentRead, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ExternalApiPermissions.AllowsConsentRead(ctx.User)));
        options.AddPolicy(ConsentDecide, policy =>
        {
            policy.RequireAuthenticatedUser();
            policy.Requirements.Add(new ExternalSystemRequirement(ExternalSystemOperation.ConsentDecide));
        });
        options.AddPolicy(GrantRevoke, policy =>
        {
            policy.RequireAuthenticatedUser();
            policy.Requirements.Add(new ExternalSystemRequirement(ExternalSystemOperation.GrantRevoke));
        });
        options.AddPolicy(GrantVerify, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ExternalApiPermissions.AllowsGrantVerify(ctx.User)));
        options.AddPolicy(GrantRecordVerify, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ExternalApiPermissions.AllowsGrantVerify(ctx.User) || AllowsAuditRead(ctx)));

        options.AddPolicy(CatalogArtifactUploader, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => HasAnyRole(ctx.User, [GatewayRole.CatalogArtifactUploader])));

        // Security review: previously RequireAuthorization(GatewayAuthSchemes.Scim) referenced a non-existent policy.
        // Only an identity issued by the SCIM scheme carrying the provisioner role is accepted, so a user token with a
        // forged or mapped "SCIM_PROVISIONER" role from another scheme does not satisfy it.
        // Furthermore, the authenticated realm must match the route {realmId}.
        options.AddPolicy(Scim, policy => policy
            .AddAuthenticationSchemes(GatewayAuthSchemes.Scim)
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => IsScimProvisioner(ctx.User))
            .RequireAssertion(MatchesRouteRealm));

        AddSecurityRolePolicy(options, CallerAttributeRead,
            [GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor, GatewayRole.FilterAdmin, GatewayRole.CallerAttributeApprover]);
        AddSecurityRolePolicy(options, CallerAttributeApprove,
            [GatewayRole.GovernanceAdmin, GatewayRole.CallerAttributeApprover]);
        AddSecurityRolePolicy(options, CallerAttributeSimulate,
            [GatewayRole.GovernanceAdmin, GatewayRole.FilterAdmin]);

        AddSecurityRolePolicy(options, VirtualFilterRead,
            [GatewayRole.FilterAdmin, GatewayRole.FilterSync, GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]);
        AddSecurityRolePolicy(options, VirtualFilterWrite,
            [GatewayRole.FilterAdmin, GatewayRole.GovernanceAdmin]);
        AddSecurityRolePolicy(options, VirtualFilterApprove,
            [GatewayRole.GovernanceAdmin]);
        AddSecurityRolePolicy(options, FilterAdmin,
            [GatewayRole.FilterAdmin]);
        AddSecurityRolePolicy(options, VirtualFilterSyncPlan,
            [GatewayRole.FilterSync, GatewayRole.FilterAdmin]);
        AddSecurityRolePolicy(options, EffectiveFilterInspect,
            [GatewayRole.FilterAdmin, GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]);

        options.AddPolicy(ProductAccess, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(AllowsProductAccess));
        AddSecurityRolePolicy(options, ProductSync,
            [GatewayRole.DataProductSync]);
        // Issue #1126: deputy relation reconciliation by the sync identity or Data Governance; never IT administration.
        AddSecurityRolePolicy(options, DeputySync,
            [GatewayRole.DeputySync, GatewayRole.GovernanceAdmin]);

        AddSecurityRolePolicy(options, OpenApiPublish,
            [GatewayRole.GovernanceAdmin, GatewayRole.SchemaPublisher, GatewayRole.GatewayAdmin]);
        AddSecurityRolePolicy(options, ProfileAdmin,
            [GatewayRole.GovernanceAdmin]);
        AddSecurityRolePolicy(options, ProfileRead,
            [GatewayRole.GatewayAdmin, GatewayRole.GovernanceAdmin, GatewayRole.SecurityAuditor]);
        AddSecurityRolePolicy(options, SunsettingRead,
            [GatewayRole.GovernanceAdmin, GatewayRole.SchemaPublisher, GatewayRole.GatewayAdmin]);
        AddSecurityRolePolicy(options, SunsettingEvaluate,
            [GatewayRole.GovernanceAdmin, GatewayRole.SchemaPublisher, GatewayRole.Consumer, GatewayRole.GatewayAdmin]);
        AddSecurityRolePolicy(options, ComplianceCertificateRead,
            [GatewayRole.GovernanceAdmin, GatewayRole.GatewayAdmin, GatewayRole.SecurityAuditor]);

        options.AddPolicy(SqlEndpointRegister, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => GatewayAdminPolicy.IsGatewayAdmin(ctx.User) && !ctx.User.IsReadOnly()));
    }

    /// <summary>True when the principal has an authenticated SCIM-scheme identity with the provisioner role and no other roles.</summary>
    public static bool IsScimProvisioner(ClaimsPrincipal? principal) =>
        principal?.Identities.Any(i =>
            i.IsAuthenticated &&
            string.Equals(i.AuthenticationType, GatewayAuthSchemes.Scim, StringComparison.Ordinal) &&
            i.HasClaim(i.RoleClaimType, ScimProvisionerRole) &&
            !i.Claims.Any(c => c.Type == i.RoleClaimType && !string.Equals(c.Value, ScimProvisionerRole, StringComparison.Ordinal))) == true;

    /// <summary>
    /// Defense-in-depth: enforces that the identity's autheris:realm claim matches the route realmId when invoked in an HTTP context.
    /// </summary>
    internal static bool MatchesRouteRealm(AuthorizationHandlerContext ctx)
    {
        if (ctx.Resource is HttpContext httpContext &&
            httpContext.Request.RouteValues.TryGetValue("realmId", out var routeRealmObj) &&
            routeRealmObj?.ToString() is { Length: > 0 } routeRealm)
        {
            var tokenRealm = ctx.User.FindFirst("autheris:realm")?.Value;
            return string.Equals(routeRealm, tokenRealm, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    /// <summary>Roles that satisfy a named role policy (used for diagnostics only).</summary>
    public static bool TryGetPolicyRoles(string policyName, out string[] roles)
    {
        roles = policyName switch
        {
            GovernanceAdmin => GovernanceAdminRoles,
            ItAdmin => ItAdminRoles,
            AuditRead => AuditReadRoles,
            SchemaPublisher => SchemaPublisherRoles,
            MetricsScrape => MetricsScrapeRoles,
            MetricsScraper => MetricsScrapeRoles,
            AdminOnly => AdminOnlyRoles,
            McpCaller => McpCallerRoles,
            UsageAdmin => UsageAdminRoles,
            Scim => ScimProvisionerRoles,
            CatalogArtifactUploader => CatalogArtifactUploaderRoles,
            CallerAttributeRead => CallerAttributeReadRoles,
            CallerAttributeApprove => CallerAttributeApproveRoles,
            CallerAttributeSimulate => CallerAttributeSimulateRoles,
            VirtualFilterRead => VirtualFilterReadRoles,
            VirtualFilterWrite => VirtualFilterWriteRoles,
            VirtualFilterApprove => VirtualFilterApproveRoles,
            FilterAdmin => FilterAdminRoles,
            VirtualFilterSyncPlan => VirtualFilterSyncPlanRoles,
            EffectiveFilterInspect => EffectiveFilterInspectRoles,
            ProductSync => ProductSyncRoles,
            DeputySync => DeputySyncRoles,
            OpenApiPublish => OpenApiPublishRoles,
            ProfileAdmin => ProfileAdminRoles,
            ProfileRead => ProfileReadRoles,
            SqlEndpointRegister => ItAdminRoles,
            SunsettingRead => SunsettingReadRoles,
            SunsettingEvaluate => SunsettingEvaluateRoles,
            ComplianceCertificateRead => ComplianceCertificateReadRoles,
            _ => []
        };
        return roles.Length > 0;
    }

    private static void AddSecurityRolePolicy(
        AuthorizationOptions options,
        string name,
        GatewayRole[] gatewayRoles)
    {
        options.AddPolicy(name, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => HasSecurityRole(ctx, gatewayRoles)));
    }

    private static bool TryGetSecurityContext(
        HttpContext httpContext,
        [NotNullWhen(true)] out SecurityPrincipalContext? security)
    {
        try
        {
            security = EndpointSecurity.GetSecurityContext(httpContext);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or ArgumentException)
        {
            security = null;
            return false;
        }
    }

    private static bool AllowsGovernanceAdmin(AuthorizationHandlerContext ctx)
        => HasExactRole(ctx, nameof(GatewayRole.GovernanceAdmin));

    /// <summary>
    /// True when the request satisfies the <see cref="GovernanceAdmin"/> policy exactly as an endpoint with
    /// <c>.RequireAuthorization(GatewayPolicies.GovernanceAdmin)</c> evaluates it (authenticated user, exact role).
    /// For code that lists what such an endpoint would accept, so the listing and the endpoint never disagree.
    /// </summary>
    internal static bool SatisfiesGovernanceAdminPolicy(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.User?.Identity?.IsAuthenticated == true &&
               AllowsGovernanceAdmin(new AuthorizationHandlerContext([], context.User, context));
    }

    private static bool AllowsItAdmin(AuthorizationHandlerContext ctx)
    {
        if (ctx.User?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        if (ctx.Resource is HttpContext httpContext && !TryGetSecurityContext(httpContext, out _))
        {
            return false;
        }

        return GatewayAdminPolicy.IsGatewayAdmin(ctx.User);
    }

    private static bool AllowsAuditRead(AuthorizationHandlerContext ctx)
        => AllowsGovernanceAdmin(ctx)
            || HasSecurityRole(ctx, [GatewayRole.SecurityAuditor]);

    /// <summary>The exact (unprefixed, non-implied) role on the request's security context, or on the principal outside a request.</summary>
    private static bool HasExactRole(AuthorizationHandlerContext ctx, string roleName)
    {
        if (ctx.User?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        if (ctx.Resource is HttpContext httpContext)
        {
            return TryGetSecurityContext(httpContext, out var security) && HasAnyExactRole(security.Roles, [roleName]);
        }

        return HasAnyRole(ctx.User, [roleName]);
    }

    internal static bool HasSecurityRole(
        AuthorizationHandlerContext ctx,
        GatewayRole[] gatewayRoles)
    {
        foreach (var required in gatewayRoles)
        {
            if (GatewayRole.GovernanceAdmin.Implies(required) && AllowsGovernanceAdmin(ctx))
            {
                return true;
            }

            if (GatewayRole.GatewayAdmin.Implies(required) && AllowsItAdmin(ctx))
            {
                return true;
            }
        }

        if (ctx.Resource is HttpContext httpContext)
        {
            return TryGetSecurityContext(httpContext, out var security) && security.HasAnyRole(gatewayRoles);
        }

        return HasAnyRole(ctx.User, gatewayRoles);
    }

    private static bool AllowsProductAccess(AuthorizationHandlerContext ctx)
    {
        if (ctx.User?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        bool sync = HasExactRole(ctx, nameof(GatewayRole.DataProductSync));
        bool admin = HasExactRole(ctx, nameof(GatewayRole.DataProductAdmin)) || GatewayAdminPolicy.IsGatewayAdmin(ctx.User);
        return !sync || admin;
    }

    /// <summary>
    /// Fluent route helper to enforce strongly-typed GatewayRole requirements on Minimal API endpoints.
    /// </summary>
    public static RouteHandlerBuilder RequireGatewayRole(this RouteHandlerBuilder builder, params GatewayRole[] roles)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(roles);

        return builder.RequireAuthorization(policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ctx.Resource is HttpContext httpContext
                ? HasAnyRequestRole(httpContext, roles)
                : HasAnyRole(ctx.User, roles)));
    }
}
