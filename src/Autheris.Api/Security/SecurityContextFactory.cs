namespace Autheris.Api.Security;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Application.Security;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Architecture Phase 1: Canonical factory that transforms an authenticated HttpContext
/// into an immutable, strictly validated SecurityPrincipalContext.
/// </summary>
public static class SecurityContextFactory
{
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

        // 2. Resolve Groups. A principal that did not pass the identity pipeline (or whose resolution is degraded or expired) has no
        // known groups: Degraded with an empty set, never "member of no group".
        var timeProvider = context.RequestServices?.GetService(typeof(TimeProvider)) as TimeProvider ?? TimeProvider.System;
        var groupStatus = Autheris.Domain.Identity.GroupResolutionClaims.Read(user, timeProvider.GetUtcNow());
        var groupsExpireAt = Autheris.Domain.Identity.GroupResolutionClaims.ReadExpiresAt(user);
        IReadOnlySet<Sid> groupSids = groupStatus == Autheris.Domain.Identity.GroupResolutionStatus.Complete
            ? user.GetGroupSids()
            : new HashSet<Sid>();

        // 3. Resolve roles (RV-03: the admin role is decided exclusively by GatewayAdminPolicy, never through ForwardAuth; prefixed role
        // values grant nothing).
        var roles = SecurityPrincipalContext.BuildRoles(user);

        // 4. Extract Client IP
        var clientIp = context.RequestServices?.GetService(typeof(Autheris.Application.Common.Interfaces.IClientIpResolver)) is Autheris.Application.Common.Interfaces.IClientIpResolver ipResolver
            ? ipResolver.ResolveClientIp()
            : context.Connection.RemoteIpAddress;

        return new SecurityPrincipalContext
        {
            UserSid = userSid,
            GroupSids = groupSids,
            GroupResolutionStatus = groupStatus,
            GroupsExpireAt = groupsExpireAt,
            Roles = roles,
            AuthenticationScheme = user.Identity?.AuthenticationType ?? "Unknown",
            IsAuthenticated = true,
            RealmKind = SecurityPrincipalContext.ReadPipelineRealmKind(user),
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

        // Issue #1990: an agent identity is labelled with its kind and parent blueprint (validated token claims only).
        var isAgent = isAuthenticated && AgentIdentityClaims.IsAgentIdentity(context.User.Claims);
        var blueprint = isAgent ? AgentIdentityClaims.ReadBlueprintAppId(context.User.Claims) : null;

        var normalizedApp = CallerLabelNormalizer.NormalizeApplication(app);
        var normalizedVer = CallerLabelNormalizer.NormalizeVersion(ver);
        var normalizedQry = CallerLabelNormalizer.NormalizeQueryName(qry);
        var normalizedClientId = CallerLabelNormalizer.NormalizeClientId(clientId);

        return new CallerContext(normalizedApp, normalizedVer, normalizedQry, normalizedClientId)
        {
            IsClientAsserted = app != null || ver != null || qry != null,
            SubjectKind = isAgent ? CallerContext.AgentSubjectKind : null,
            AgentBlueprintAppId = blueprint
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
