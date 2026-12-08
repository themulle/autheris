namespace Autheris.Api.Middleware;

using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Architecture Phase 1: Ingress middleware establishing an immutable SecurityPrincipalContext.
/// Subsumes tenant and identity resolution, guaranteeing fail-closed cross-tenant isolation.
/// </summary>
public sealed class SecurityContextResolutionMiddleware(RequestDelegate next)
{
    public const string TenantCollisionCode = "TENANT_ID_COLLISION";
    public const string TenantUnknownCode = "TENANT_UNKNOWN";
    public const string TenantRegistryUnavailableCode = "TENANT_REGISTRY_UNAVAILABLE";
    public const string TenantRegistrationRateLimitedCode = "TENANT_REGISTRATION_RATE_LIMITED";
    public const string GroupsUnresolvedCode = "identity.groups_unresolved";
    public const string TenantUnresolvedCode = TenantUnresolvedException.Code;
    public const string TenantClaimInvalidCode = TenantClaimInvalidException.Code;

    // Cached per options instance: a configuration reload yields a new instance, which rebuilds the guard.
    // CR-ADG-40: one immutable reference, so a reader can never pair new options with an old guard (a value tuple is copied non-atomically).
    private sealed record GuardCacheEntry(GatewayOptions Options, TenantCollisionGuard Guard);

    private volatile GuardCacheEntry? _cached;

    private TenantCollisionGuard? ResolveGuard(HttpContext context)
    {
        GatewayOptions? options;
        try
        {
            options = context.RequestServices?.GetService<IOptionsMonitor<GatewayOptions>>()?.CurrentValue;
        }
        catch (Exception)
        {
            return null;
        }

        if (options == null) return null;
        var cached = _cached;
        if (cached is not null && ReferenceEquals(cached.Options, options)) return cached.Guard;
        try
        {
            var guard = TenantCollisionGuard.FromOptions(options);
            _cached = new GuardCacheEntry(options, guard);
            return guard;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The collision gate is bypassed only for a ClusterAdmin POST on the exact resolve-collision shape.</summary>
    internal static bool AllowsCollisionGateBypass(bool isClusterAdmin, string method, string? path) =>
        isClusterAdmin && HttpMethods.IsPost(method) && IsTenantRegistryResolveCollisionPath(path);

    /// <summary>True only for the exact shape <c>/api/v1/admin/tenant-registry/{id}/resolve-collision</c>: one non-empty id segment, no extra segments, no unsafe delimiters.</summary>
    internal static bool IsTenantRegistryResolveCollisionPath(string? path)
    {
        const string prefix = ApiRoutes.AdminTenantRegistry + "/";
        const string suffix = "/resolve-collision";
        if (string.IsNullOrEmpty(path) || GatewayEndpointMetadata.HasUnsafeRawDelimiters(path))
        {
            return false;
        }

        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || !path.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var idLength = path.Length - prefix.Length - suffix.Length;
        return idLength > 0 && path.AsSpan(prefix.Length, idLength).IndexOf('/') < 0;
    }

    /// <summary>B-1: a tenant whose id collides case-insensitively with another configured tenant is denied (fail closed); so is any request whose guard cannot be resolved.</summary>
    private async Task<bool> DenyCollidingTenantAsync(HttpContext context, SecurityPrincipalContext securityContext)
    {
        // Allow ClusterAdmin calling POST /api/v1/admin/tenant-registry/{tenantId}/resolve-collision through collision gate
        if (AllowsCollisionGateBypass(securityContext.IsClusterAdmin, context.Request.Method, context.Request.Path.Value))
        {
            return false;
        }

        var guard = ResolveGuard(context);
        var unresolved = guard == null;
        if (!unresolved && (!guard!.HasCollisions || !guard.IsDenied(securityContext.ResolvedTenant?.Value ?? securityContext.TenantId.Value)))
        {
            return false;
        }

        await WriteCollisionDenialAsync(context, securityContext,
            unresolved ? "tenant collision guard could not be resolved (fail closed)" : "tenant id collides case-insensitively with another tenant id").ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// CR-ADG-31 / registers the tenant of an authenticated principal in the tenant registry (never for anonymous
    /// requests; <see cref="SecurityContextFactory"/> has validated the id as a <c>TenantId</c>). Returns true when the request was answered:
    /// 403 for a collision, 429 when the issuer exhausted its budget for new tenants, 503 when the registry cannot decide.
    /// Without a registered <see cref="ITenantRegistry"/> the legacy behaviour is unchanged.
    /// </summary>
    private async Task<bool> DenyByRegistryAsync(HttpContext context, SecurityPrincipalContext securityContext)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var registry = context.RequestServices?.GetService<ITenantRegistry>();
        if (registry == null)
        {
            return false;
        }

        TenantRegistration? result;
        try
        {
            // M-A2: a tenant that a ClusterAdmin selected by header is looked up only. A header can never register a tenant or mark a
            // collision (which would lock the tenant's whole spelling group); an unknown tenant is refused.
            result = securityContext.TenantSelectedByHeader
                ? await registry.TryGetAsync(securityContext.TenantId, context.RequestAborted).ConfigureAwait(false)
                : await registry.RegisterOrGetAsync(securityContext.TenantId, BudgetKey(context.User), context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger<SecurityContextResolutionMiddleware>()
                .LogError(ex, "The tenant registry is unavailable; the request is denied (fail closed).");
            await WriteJsonAsync(context, StatusCodes.Status503ServiceUnavailable, "The tenant registry is unavailable.", TenantRegistryUnavailableCode).ConfigureAwait(false);
            return true;
        }

        switch (result)
        {
            case TenantRegistration.Registered:
            case TenantRegistration.Existing:
                return false;
            case null:
                await WriteJsonAsync(context, StatusCodes.Status403Forbidden, "The selected tenant is not registered.", TenantUnknownCode).ConfigureAwait(false);
                return true;
            case TenantRegistration.RateLimited:
                await WriteJsonAsync(context, StatusCodes.Status429TooManyRequests, "Too many new tenants were registered for this identity provider issuer.", TenantRegistrationRateLimitedCode).ConfigureAwait(false);
                return true;
            default:
                await WriteCollisionDenialAsync(context, securityContext, "tenant id collides with a registered tenant id (tenant registry)").ConfigureAwait(false);
                return true;
        }
    }

    /// <summary>
    /// Phase 5 L6: the budget key of a new tenant registration: the issuer of the token, or one bucket per authentication scheme for a token
    /// without an issuer (API keys, forward auth), so that issuer-less callers do not share a single bucket.
    /// </summary>
    private static string BudgetKey(ClaimsPrincipal user)
    {
        var issuer = user.FindFirst("iss")?.Value;
        return !string.IsNullOrWhiteSpace(issuer) ? issuer : $"scheme:{user.Identity?.AuthenticationType ?? "unknown"}";
    }

    private static Task WriteJsonAsync(HttpContext context, int status, string message, string code) =>
        status == StatusCodes.Status429TooManyRequests
            ? ApiProblems.WriteTooManyRequests(context, code, message, 60, context.RequestAborted)
            : ApiProblems.WriteAsync(context, status, code, message, context.RequestAborted);

    private static async Task WriteCollisionDenialAsync(HttpContext context, SecurityPrincipalContext securityContext, string reason)
    {
        try
        {
            // A denial never depends on the audit write: the best-effort helper logs and counts a failing sink instead of throwing.
            var audit = context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();
            await audit.RecordBestEffortAsync(new AuditLogEntry
            {
                TenantId = securityContext.ResolvedTenant ?? TenantId.Platform,
                EventType = AuditEventTypes.TenantCollisionDenied,
                ActorSid = securityContext.UserSid,
                TargetTable = string.Empty,
                Decision = "DENY",
                TraceId = context.TraceIdentifier,
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { reason, path = context.Request.Path.Value })
            }, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // The denial does not depend on the audit write; a failing audit sink must not turn the denial into an allow or a 500.
            context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger<SecurityContextResolutionMiddleware>()
                .LogError(ex, "Audit write for a tenant collision denial failed.");
        }

        await ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden, TenantCollisionCode,
            "The tenant id is ambiguous (differs from another tenant id only in case) and is denied until an operator resolves the collision.", context.RequestAborted).ConfigureAwait(false);
    }

    private static Task WriteCrossTenantForbiddenAsync(HttpContext context) =>
        ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden, ApiErrorCodes.CrossTenantAccessForbidden,
            "Cross-tenant access forbidden.", context.RequestAborted);

    private readonly CrossTenantDenialAuditLimiter _denialAuditLimiter = new();

    /// <summary>Best-effort, rate-limited audit of a refused tenant header in the caller's home bucket. Never echoes the header value.</summary>
    private async Task WriteCrossTenantDenialAuditAsync(HttpContext context, CrossTenantHeaderException denied)
    {
        try
        {
            var time = context.RequestServices?.GetService<TimeProvider>() ?? TimeProvider.System;
            if (!_denialAuditLimiter.TryAcquire(denied.UserSid.Value, time.GetUtcNow()))
            {
                return;
            }

            var audit = context.RequestServices?.GetService<Autheris.Application.Audit.IAuditWriter>();
            if (audit is null)
            {
                return;
            }

            var template = (context.GetEndpoint() as Microsoft.AspNetCore.Routing.RouteEndpoint)?.RoutePattern.RawText;
            await audit.RecordBestEffortAsync(new AuditLogEntry
            {
                TenantId = denied.HomeTenant ?? TenantId.Platform,
                EventType = AuditEventTypes.CrossTenantAccessDenied,
                ActorSid = denied.UserSid,
                TargetTable = string.Empty,
                Decision = "DENY",
                TraceId = context.TraceIdentifier,
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new { reason = denied.Reason, path = template })
            }, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.RequestServices?.GetService<ILoggerFactory>()?.CreateLogger<SecurityContextResolutionMiddleware>()
                .LogError(ex, "Audit write for a cross-tenant header denial failed.");
        }
    }

    public async Task InvokeAsync(HttpContext context)
    {
        SecurityPrincipalContext securityContext;
        try
        {
            securityContext = SecurityContextFactory.CreateFromHttpContext(context);
        }
        catch (CrossTenantHeaderException denied)
        {
            await WriteCrossTenantDenialAuditAsync(context, denied).ConfigureAwait(false);
            await WriteCrossTenantForbiddenAsync(context).ConfigureAwait(false);
            return;
        }
        catch (SecurityException)
        {
            await ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden, ApiErrorCodes.CrossTenantAccessForbidden,
                "Cross-tenant access forbidden.", context.RequestAborted).ConfigureAwait(false);
            return;
        }
        catch (UnauthorizedAccessException)
        {
            // RV-02: authenticated principal without canonical SID – never fall back to a display name.
            await ApiProblems.WriteAsync(context, StatusCodes.Status401Unauthorized, ApiErrorCodes.UnauthorizedNoSid,
                "Authenticated user lacks a valid SID claim.", context.RequestAborted).ConfigureAwait(false);
            return;
        }
        catch (ArgumentException)
        {
            await ApiProblems.WriteAsync(context, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidTenantId,
                "Invalid tenant identifier.", context.RequestAborted).ConfigureAwait(false);
            return;
        }

        // DT-A-4 / DT-SC-10: the tenant gate runs before the collision guard and the registry. Anonymous endpoints (endpoint metadata only)
        // never read the tenant: they skip the gate. A ClusterAdmin without tenant passes (global operations); a tenant-scoped operation
        // then needs X-Tenant-ID and otherwise throws TENANT_UNRESOLVED at the tenant read.
        if (securityContext.IsAuthenticated && context.GetEndpoint()?.Metadata.GetMetadata<IAllowAnonymous>() is null)
        {
            if (securityContext.TenantClaimInvalid)
            {
                await WriteJsonAsync(context, StatusCodes.Status403Forbidden, "The tenant claim of the caller is invalid.", TenantClaimInvalidCode).ConfigureAwait(false);
                return;
            }

            if (securityContext.ResolvedTenant is null && !securityContext.IsClusterAdmin)
            {
                await WriteJsonAsync(context, StatusCodes.Status403Forbidden, "The caller has no resolvable tenant.", TenantUnresolvedCode).ConfigureAwait(false);
                return;
            }
        }

        // A caller whose groups are unknown reaches no data transport (identity self-info endpoints carry no transport).
        if (securityContext.IsAuthenticated &&
            securityContext.GroupResolutionStatus != GroupResolutionStatus.Complete &&
            context.GetEndpoint()?.Metadata.GetMetadata<Autheris.Api.Endpoints.IngressTransportMetadata>() is not null)
        {
            await WriteJsonAsync(context, StatusCodes.Status403Forbidden, GroupsUnresolvedCode + ": the groups of the caller could not be resolved.", GroupsUnresolvedCode).ConfigureAwait(false);
            return;
        }

        if (securityContext.ResolvedTenant is not null)
        {
            if (await DenyCollidingTenantAsync(context, securityContext).ConfigureAwait(false))
            {
                return;
            }

            if (await DenyByRegistryAsync(context, securityContext).ConfigureAwait(false))
            {
                return;
            }
        }

        // Extension Point 1A: Role & Group SID Enrichment
        var authPluginHost = context.RequestServices?.GetService<IAuthPluginHost>();
        var authOptions = context.RequestServices?.GetService<IOptions<GatewayOptions>>()?.Value.Plugins.Auth;

        if (securityContext.IsAuthenticated &&
            securityContext.ResolvedTenant is { } pluginTenant &&
            authOptions?.Enabled == true &&
            authOptions.AllowRoleEnrichment &&
            authPluginHost != null &&
            authPluginHost.HasRoleProviders)
        {
            var pluginContext = new PluginSecurityContext
            {
                TenantId = pluginTenant,
                UserSid = securityContext.UserSid,
                GroupSids = securityContext.GroupSids,
                ExistingTenantRoles = securityContext.TenantRoles,
                Claims = securityContext.Claims?.ToList() ?? (IReadOnlyList<Claim>)context.User.Claims.ToList(),
                ClientIp = securityContext.ClientIp,
                AuthenticationScheme = securityContext.AuthenticationScheme
            };

            var enrichment = await authPluginHost.EnrichRolesAsync(pluginContext, context.RequestAborted).ConfigureAwait(false);
            if (!enrichment.IsSuccess)
            {
                await ApiProblems.WriteAsync(context, StatusCodes.Status403Forbidden,
                    string.Equals(enrichment.ErrorCode, ApiErrorCodes.AuthPluginTimeout, StringComparison.Ordinal) ? ApiErrorCodes.AuthPluginTimeout : ApiErrorCodes.AuthPluginFailed,
                    "Authentication plugin execution failed.", context.RequestAborted).ConfigureAwait(false);
                return;
            }

            // Enrichment is control-plane input only. Its roles and SIDs never join the data-plane GroupSids or TenantRoles.
            securityContext = securityContext with { ControlPlaneEnrichment = BuildControlPlaneEnrichment(enrichment.Result, authOptions) };
        }

        context.Items[SecurityPrincipalContext.ItemKey] = securityContext;
        if (securityContext.ResolvedTenant is { } resolvedTenant)
        {
            context.Items[SecurityPrincipalContext.TenantIdItemKey] = resolvedTenant;
        }

        // Issue #447: a transport denial is audited while the request runs, before the access audit finalizer attributes the
        // request; the caller and tenant are therefore recorded on the audit context as soon as they are resolved.
        if (context.RequestServices?.GetService<Autheris.Domain.Audit.AuditContext>() is { } requestAuditContext)
        {
            AccessAuditMiddleware.ResolveSecurityContext(context, requestAuditContext);
        }

        using (securityContext.ResolvedTenant is { } telemetryTenant ? TelemetryTenantContext.Enter(telemetryTenant) : NoopScope.Instance)
        {
            if (securityContext.ResolvedTenant is { } tagTenant &&
                System.Diagnostics.Activity.Current != null && System.Diagnostics.Activity.Current.IsAllDataRequested)
            {
                System.Diagnostics.Activity.Current.SetTag(TelemetryAttributes.AutherisTenantId, tagTenant.Value);
            }

            await next(context).ConfigureAwait(false);
        }
    }

    private static ControlPlaneEnrichment BuildControlPlaneEnrichment(PluginRoleEnrichmentResult result, Autheris.Domain.Options.Plugins.AuthPluginOptions options)
    {
        var maxSids = Math.Clamp(options.MaxEnrichedGroupSidsPerCaller, 1, 1024);
        var sids = new HashSet<Sid>();
        var dropped = 0;
        foreach (var sid in result.AddedGroupSids)
        {
            if (!SidFormat.IsGroupSid(sid.Value) || sids.Count >= maxSids)
            {
                dropped++;
                continue;
            }

            sids.Add(sid);
        }

        if (dropped > 0)
        {
            Autheris.Application.Identity.IdentityGroupMetrics.RecordRejected(Autheris.Application.Identity.IdentityGroupMetrics.SourcePlugin, dropped);
        }

        return new ControlPlaneEnrichment(new HashSet<string>(result.AddedRoles, StringComparer.OrdinalIgnoreCase), sids);
    }

    private sealed class NoopScope : IDisposable
    {
        public static readonly NoopScope Instance = new();

        public void Dispose()
        {
        }
    }
}
