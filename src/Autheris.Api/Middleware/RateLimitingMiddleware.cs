using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Middleware;

public sealed class PreAuthIpRateLimitingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly GatewayOptions _gatewayOptions;
    private readonly PreAuthIpRateLimitOptions _options;
    private readonly IRateLimiterService _rateLimiter;

    public PreAuthIpRateLimitingMiddleware(
        RequestDelegate next,
        IOptions<GatewayOptions> options,
        IRateLimiterService rateLimiter)
    {
        _next = next;
        _gatewayOptions = options.Value;
        _options = options.Value.RateLimiting.PreAuthIpRateLimit;
        _rateLimiter = rateLimiter;
    }

    private static readonly Meter Meter = new("Autheris.Core");
    internal static readonly Counter<long> RateLimitExceededCounter = Meter.CreateCounter<long>(
        "autheris.ratelimit.rejections", description: "Rate limit rejections count");

    internal static void RecordRejection(string limitKind, string tier = "default") =>
        RateLimitExceededCounter.Add(1,
            new KeyValuePair<string, object?>("limit_kind", limitKind),
            new KeyValuePair<string, object?>("tier", tier));

    public async Task InvokeAsync(HttpContext context)
    {
        // Skip health probes or when rate limiting is explicitly disabled (warn_disable_rate_limiting).
        // E-13: /metrics is authenticated and therefore rate limited like every other path (no PBKDF2 amplification);
        // health probes never run Basic authentication (see BasicAuthenticationHandler).
        if (GatewayEndpointMetadata.IsHealthProbe(context) ||
            _gatewayOptions.IsRateLimitingDisabled)
        {
            await _next(context);
            return;
        }

        // Issue #44: Exempt requests carrying an Authorization Bearer token from the pre-auth IP limit.
        // They are strictly governed downstream by PostAuthSidRateLimitingMiddleware (per-identity SID bucket) and CostQuota.
        // Basic credentials are exempt in the same way. Failed Basic attempts are throttled by the credential guard BEFORE any password
        // hash is computed (per user+IP and per IP) and unauthenticated requests are charged against this budget after authentication.
        // A document that an authentication handler serves itself (OAuth resource metadata, no endpoint) is answered before the checks
        // downstream could charge anybody, so it is not exempt.
        if (_options.ExemptAuthenticatedRequests &&
            (context.GetEndpoint() is not null || !context.Request.Path.StartsWithSegments("/.well-known", StringComparison.OrdinalIgnoreCase)) &&
            context.Request.Headers.TryGetValue("Authorization", out var authHeader) &&
            (authHeader.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ||
             (_gatewayOptions.Authentication.BasicAuth.Enabled &&
              authHeader.ToString().StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))))
        {
            PreAuthIpBudget.Defer(context, _gatewayOptions, _rateLimiter);
            try
            {
                await _next(context);
            }
            catch (Exception) when (PreAuthIpBudget.IsDeferred(context) && !context.Response.HasStarted && !context.RequestAborted.IsCancellationRequested)
            {
                // Authentication failed with an error before anybody was charged.
                if (await PreAuthIpBudget.TryChargeDeferredAsync(context, _gatewayOptions, _rateLimiter).ConfigureAwait(false))
                {
                    throw;
                }
            }

            return;
        }

        if (await PreAuthIpBudget.TryChargeAsync(context, _gatewayOptions, _rateLimiter).ConfigureAwait(false))
        {
            await _next(context);
        }
    }

    internal static string ResolveClientIp(HttpContext context, GatewayOptions gatewayOptions)
    {
        string ip = "127.0.0.1";
        if (gatewayOptions.ReverseProxy.Enabled && context.Connection.RemoteIpAddress != null)
        {
            ip = context.Connection.RemoteIpAddress.ToString();
        }
        else if (context.Items.TryGetValue("OriginalTcpRemoteIp", out var origIpObj))
        {
            if (origIpObj is System.Net.IPAddress origIp)
            {
                ip = origIp.ToString();
            }
            else if (origIpObj is string origIpStr && !string.IsNullOrWhiteSpace(origIpStr))
            {
                ip = origIpStr;
            }
        }
        else if (context.Connection.RemoteIpAddress != null)
        {
            ip = context.Connection.RemoteIpAddress.ToString();
        }
        return ip;
    }
}

/// <summary>
/// The pre-authentication IP budget of a request. A request with a bearer or Basic credential defers the charge until its caller is known;
/// afterwards exactly one budget is charged: the SID bucket of an authenticated caller, or the IP budget at every point that answers a
/// request before the SID bucket is reached.
/// </summary>
internal static class PreAuthIpBudget
{
    private const string DeferredItemKey = "Autheris_PreAuthExempted";

    /// <summary>Marks the request and keeps its charge, so every later point that refuses the request can make it.</summary>
    public static void Defer(HttpContext context, GatewayOptions gatewayOptions, IRateLimiterService rateLimiter) =>
        context.Items[DeferredItemKey] = () => TryChargeAsync(context, gatewayOptions, rateLimiter);

    public static bool IsDeferred(HttpContext context) => context.Items.ContainsKey(DeferredItemKey);

    /// <summary>Another limit governs the request from here on.</summary>
    public static void Settle(HttpContext context) => context.Items.Remove(DeferredItemKey);

    /// <summary>Charges a deferred request now; true without a charge when nothing is deferred. False: the 429 answer is written.</summary>
    public static async Task<bool> TryChargeDeferredAsync(HttpContext context, GatewayOptions gatewayOptions, IRateLimiterService rateLimiter)
    {
        if (gatewayOptions.IsRateLimitingDisabled || !IsDeferred(context))
        {
            return true;
        }

        Settle(context);
        return await TryChargeAsync(context, gatewayOptions, rateLimiter).ConfigureAwait(false);
    }

    /// <summary>The same with the charge that <see cref="Defer"/> kept, for a middleware that has no other use for the limits.</summary>
    public static Task<bool> TryChargeDeferredAsync(HttpContext context)
    {
        var charge = context.Items.TryGetValue(DeferredItemKey, out var deferred) ? deferred as Func<Task<bool>> : null;
        Settle(context);
        return charge is null ? Task.FromResult(true) : charge();
    }

    /// <summary>Charges the request to its client IP. False: the budget is used up and the 429 answer is written.</summary>
    public static async Task<bool> TryChargeAsync(HttpContext context, GatewayOptions gatewayOptions, IRateLimiterService rateLimiter)
    {
        // SEC M-08: Aggregate IPv6 clients to /64 so address rotation within a prefix does not yield fresh buckets.
        var ip = Autheris.Infrastructure.RateLimiting.ClientIpRateLimitKey.Normalize(PreAuthIpRateLimitingMiddleware.ResolveClientIp(context, gatewayOptions));
        var result = await rateLimiter.CheckPreAuthIpAsync(ip, gatewayOptions.RateLimiting.PreAuthIpRateLimit, context.RequestAborted).ConfigureAwait(false);
        if (result.Allowed)
        {
            return true;
        }

        PreAuthIpRateLimitingMiddleware.RecordRejection("pre_auth_ip");
        await ApiProblems.WriteTooManyRequests(context, ApiErrorCodes.RateLimitExceeded, "Pre-auth IP rate limit exceeded. Wait before retrying.", result.RetryAfterSeconds, context.RequestAborted).ConfigureAwait(false);
        return false;
    }
}

public sealed class PostAuthSidRateLimitingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly GatewayOptions _gatewayOptions;
    private readonly PostAuthSidRateLimitOptions _options;
    private readonly IRateLimiterService _rateLimiter;

    public PostAuthSidRateLimitingMiddleware(
        RequestDelegate next,
        IOptions<GatewayOptions> options,
        IRateLimiterService rateLimiter)
    {
        _next = next;
        _gatewayOptions = options.Value;
        _options = options.Value.RateLimiting.PostAuthSidRateLimit;
        _rateLimiter = rateLimiter;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Skip health, metrics, and SCIM endpoints (SCIM uses per-realm ScimEndpointGuard limits),
        // or when rate limiting is explicitly disabled (warn_disable_rate_limiting).
        if (GatewayEndpointMetadata.IsHealthProbe(context) ||
            GatewayEndpointMetadata.IsMetricsEndpoint(context) ||
            context.GetEndpoint()?.Metadata.GetMetadata<ScimEndpointGuardMetadata>() is not null ||
            GatewayAuthSchemes.IsScimPath(context.Request.Path) ||
            _gatewayOptions.IsRateLimitingDisabled)
        {
            // A deferred charge stays open: TenantHeaderRejectionMiddleware charges it when it refuses the request and settles it otherwise.
            await _next(context);
            return;
        }

        if (context.User.Identity?.IsAuthenticated != true)
        {
            // Anonymous requests proceed to endpoint for authorization / authentication challenge.
            // Bearer-exempted requests that failed authentication were already IP-limited by
            // UnauthenticatedBearerIpRateLimitingMiddleware (SR-M-02), which runs before authorization.
            await _next(context);
            return;
        }

        var sid = context.User.GetUserSid()?.Value;
        if (string.IsNullOrEmpty(sid))
        {
            if (!await PreAuthIpBudget.TryChargeDeferredAsync(context, _gatewayOptions, _rateLimiter).ConfigureAwait(false))
            {
                return;
            }

            await ApiProblems.WriteAsync(context, StatusCodes.Status401Unauthorized, ApiErrorCodes.UnauthorizedNoSid, "Authenticated user lacks a valid SID claim.", context.RequestAborted).ConfigureAwait(false);
            return;
        }

        PreAuthIpBudget.Settle(context);
        var result = await _rateLimiter.CheckPostAuthSidAsync(sid, _options, context.RequestAborted);
        if (!result.Allowed)
        {
            PreAuthIpRateLimitingMiddleware.RecordRejection("post_auth_sid");
            await ApiProblems.WriteTooManyRequests(context, ApiErrorCodes.RateLimitExceeded, "Per-user SID rate limit exceeded.", result.RetryAfterSeconds, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        await _next(context);
    }
}

/// <summary>
/// SR-M-02: Requests that skipped the pre-auth IP limit because they carry a Bearer header (issue #44) but are NOT
/// authenticated after <c>UseAuthentication</c> are charged against the pre-auth IP budget here. This middleware must be
/// placed between authentication and authorization so that 401/403 short-circuits cannot be used for unlimited token guessing.
/// </summary>
public sealed class UnauthenticatedBearerIpRateLimitingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly GatewayOptions _gatewayOptions;
    private readonly IRateLimiterService _rateLimiter;

    public UnauthenticatedBearerIpRateLimitingMiddleware(
        RequestDelegate next,
        IOptions<GatewayOptions> options,
        IRateLimiterService rateLimiter)
    {
        _next = next;
        _gatewayOptions = options.Value;
        _rateLimiter = rateLimiter;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (_gatewayOptions.IsRateLimitingDisabled ||
            GatewayEndpointMetadata.IsHealthProbe(context) ||
            context.User.Identity?.IsAuthenticated == true ||
            await PreAuthIpBudget.TryChargeDeferredAsync(context, _gatewayOptions, _rateLimiter).ConfigureAwait(false))
        {
            await _next(context);
        }
    }
}
