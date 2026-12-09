namespace Autheris.Api.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.Application.Security;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Architecture Phase 1: Canonical factory that transforms an authenticated HttpContext
/// into an immutable, strictly validated SecurityPrincipalContext.
/// </summary>
public static class SecurityContextFactory
{
    public const string TenantHeaderName = "X-Tenant-ID";
    public const string CallerAppHeaderName = "X-Caller-Application";
    public const string CallerAppHeaderNameAlt = "X-Application-Name";
    public const string CallerVersionHeaderName = "X-Caller-Version";
    public const string CallerVersionHeaderNameAlt = "X-Application-Version";
    public const string CallerQueryHeaderName = "X-Caller-Query-Name";
    public const string CallerQueryHeaderNameAlt = "X-Query-Name";

    public static SecurityPrincipalContext CreateFromHttpContext(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var caller = ExtractCallerContext(context);
        var user = context.User;
        if (user.Identity?.IsAuthenticated != true)
        {
            return SecurityPrincipalContext.Anonymous(caller: caller);
        }

        // 1. Resolve canonical SID (RV-02: never fall back to the display name – fail closed)
        var userSid = user.GetUserSid()
            ?? throw new UnauthorizedAccessException("Authenticated principal lacks a valid SID claim (PrimarySid, objectSid or NameIdentifier).");

        // 2. Resolve Groups
        var groupSids = user.GetGroupSids();

        // 3. Resolve Roles and partition into Cluster vs Tenant
        // RV-03: cluster scope is decided exclusively by ClusterAdminPolicy (canonical aliases, no ForwardAuth).
        var rawRoles = user.GetUserRoles();
        var clusterRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tenantRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool clusterAdminAllowed = ClusterAdminPolicy.IsCanonicalClusterAdmin(user);
        bool hasAllowedRoles = Autheris.Domain.Identity.RoleResolutionClaims.TryReadAllowedGatewayRoles(user, out var allowedGatewayRoles);

        foreach (var r in rawRoles)
        {
            if (hasAllowedRoles &&
                GatewayRoleExtensions.TryParseGatewayRoleValue(r, out _, out var parsedRole) &&
                !allowedGatewayRoles.Contains(parsedRole))
            {
                continue;
            }

            if (ClusterAdminPolicy.IsClusterAdminRole(r))
            {
                if (clusterAdminAllowed)
                {
                    clusterRoles.Add("ClusterAdmin");
                }
            }
            else
            {
                tenantRoles.Add(r);
            }
        }

        bool isClusterAdmin = clusterRoles.Contains("ClusterAdmin");

        // 4. Resolve the tenant (DT-A-2..4): claims only. The claims transformation stamped the resolved tenant (claim, realm binding or the
        // configured default tenant), so a claim-less principal is unresolved here, never a legacy sentinel. An invalid claim is flagged
        // (the middleware gate answers 403 TENANT_CLAIM_INVALID) and the header is not even looked at.
        var claim = TenantClaimReader.Read(user);
        if (claim.Kind == ClaimTenantKind.Invalid)
        {
            return BuildContext(context, caller, userSid, groupSids, tenantRoles, clusterRoles, null, true, null, false, null, false);
        }

        TenantId? claimTenant = claim.Kind == ClaimTenantKind.Valid ? (TenantId?)claim.Tenant : null;
        var claimSource = user.FindFirst(TenantSourceClaim.ClaimType)?.Value;

        // X-Tenant-ID (header names are case-insensitive) is the one explicit tenant override and selects a tenant for a canonical ClusterAdmin
        // only; it is never a fallback when resolution fails. No registry or store is consulted here: the role check comes first.
        string? headerTenant = null;
        var multiValue = false;
        if (context.Request.Headers.TryGetValue(TenantHeaderName, out var hv))
        {
            if (hv.Count > 1)
            {
                multiValue = true;
            }
            else if (!string.IsNullOrWhiteSpace(hv))
            {
                headerTenant = hv.ToString().Trim();
            }
        }

        TenantId? finalTenant = claimTenant;
        string? source = claimTenant is null ? null : claimSource;
        var tenantSelectedByHeader = false;
        if (multiValue)
        {
            throw isClusterAdmin
                ? new InvalidTenantHeaderException()
                : new CrossTenantHeaderException(TenantHeaderDenialReason.MultiValue, claimTenant, userSid);
        }

        if (!string.IsNullOrWhiteSpace(headerTenant) &&
            (claimTenant is null || !string.Equals(claimTenant.Value.Value, headerTenant, StringComparison.OrdinalIgnoreCase)))
        {
            if (!isClusterAdmin)
            {
                var reason = claimTenant is null
                    ? TenantHeaderDenialReason.NoHomeTenant
                    : TenantId.TryParse(headerTenant, out _) ? TenantHeaderDenialReason.Differs : TenantHeaderDenialReason.Invalid;
                throw new CrossTenantHeaderException(reason, claimTenant, userSid);
            }

            if (!TenantId.TryParse(headerTenant, out var selected))
            {
                throw new InvalidTenantHeaderException();
            }

            finalTenant = selected;
            tenantSelectedByHeader = true;
            source = TenantSourceClaim.Header;
        }

        return BuildContext(context, caller, userSid, groupSids, tenantRoles, clusterRoles, finalTenant, false, source, tenantSelectedByHeader, claimTenant, !string.IsNullOrWhiteSpace(headerTenant));
    }

    private static SecurityPrincipalContext BuildContext(
        HttpContext context,
        CallerContext? caller,
        Sid userSid,
        IReadOnlySet<Sid> groupSids,
        IReadOnlySet<string> tenantRoles,
        IReadOnlySet<string> clusterRoles,
        TenantId? tenant,
        bool claimInvalid,
        string? source,
        bool selectedByHeader,
        TenantId? homeTenant,
        bool headerSupplied)
    {
        var user = context.User;

        // A principal that did not pass the identity pipeline (or whose resolution is degraded or expired) has no known groups:
        // Degraded with an empty set, never "member of no group".
        var timeProvider = context.RequestServices?.GetService(typeof(TimeProvider)) as TimeProvider ?? TimeProvider.System;
        var groupStatus = Autheris.Domain.Identity.GroupResolutionClaims.Read(user, timeProvider.GetUtcNow());
        var groupsExpireAt = Autheris.Domain.Identity.GroupResolutionClaims.ReadExpiresAt(user);
        if (groupStatus != Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        {
            groupSids = new HashSet<Sid>();
        }

        // 6. Extract Client IP
        var clientIp = context.RequestServices?.GetService(typeof(Autheris.Application.Common.Interfaces.IClientIpResolver)) is Autheris.Application.Common.Interfaces.IClientIpResolver ipResolver
            ? ipResolver.ResolveClientIp()
            : context.Connection.RemoteIpAddress;

        return new SecurityPrincipalContext
        {
            UserSid = userSid,
            ResolvedTenant = tenant,
            TenantClaimInvalid = claimInvalid,
            TenantSource = source,
            GroupSids = groupSids,
            GroupResolutionStatus = groupStatus,
            GroupsExpireAt = groupsExpireAt,
            TenantRoles = tenantRoles,
            ClusterRoles = clusterRoles,
            AuthenticationScheme = user.Identity?.AuthenticationType ?? "Unknown",
            IsAuthenticated = true,
            RealmKind = SecurityPrincipalContext.ReadPipelineRealmKind(user),
            TenantSelectedByHeader = selectedByHeader,
            HomeTenant = homeTenant,
            TenantHeaderSupplied = headerSupplied,
            ClientIp = clientIp,
            Caller = caller,
            Claims = user.Claims,
            Principal = user
        };
    }

    private static CallerContext? ExtractCallerContext(HttpContext context)
    {
        string? app = GetRawHeader(context, CallerAppHeaderName, CallerAppHeaderNameAlt);
        string? ver = GetRawHeader(context, CallerVersionHeaderName, CallerVersionHeaderNameAlt);
        string? qry = GetRawHeader(context, CallerQueryHeaderName, CallerQueryHeaderNameAlt);
        bool isAuthenticated = context.User.Identity?.IsAuthenticated == true;
        string? clientId = isAuthenticated
            ? context.User.FindFirst("azp")?.Value
                ?? context.User.FindFirst("appid")?.Value
                ?? context.User.FindFirst("client_id")?.Value
            : null;

        if (app == null && ver == null && qry == null && clientId == null) return null;

        var normalizedApp = CallerLabelNormalizer.NormalizeApplication(app);
        var normalizedVer = CallerLabelNormalizer.NormalizeVersion(ver);
        var normalizedQry = CallerLabelNormalizer.NormalizeQueryName(qry);
        var normalizedClientId = CallerLabelNormalizer.NormalizeClientId(clientId);

        return new CallerContext(normalizedApp, normalizedVer, normalizedQry, normalizedClientId)
        {
            IsClientAsserted = app != null || ver != null || qry != null
        };
    }

    private static string? GetRawHeader(HttpContext context, string primary, string alt)
    {
        if (context.Request.Headers.TryGetValue(primary, out var val) && !string.IsNullOrWhiteSpace(val))
        {
            return val.ToString();
        }
        if (context.Request.Headers.TryGetValue(alt, out var altVal) && !string.IsNullOrWhiteSpace(altVal))
        {
            return altVal.ToString();
        }
        return null;
    }

    private static string? GetHeader(HttpContext context, string primary, string alt)
    {
        var raw = GetRawHeader(context, primary, alt);
        return raw != null ? SanitizeCallerHeader(raw) : null;
    }

    private static string? SanitizeCallerHeader(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var norm = CallerLabelNormalizer.NormalizeApplication(value);
        return norm is CallerLabelNormalizer.InvalidSentinel ? null : norm;
    }
}
