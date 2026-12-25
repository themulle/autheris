namespace Autheris.Api.Middleware;

using Autheris.Api.Errors;
using System;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// K-K01: Universal token revocation middleware running immediately after Authentication.
/// Enforces instantaneous revocation across all HTTP endpoints (GraphQL, WebSQL, SQL-Endpoints, OData, MCP).
/// A refused request counts against the client IP, not against the SID bucket: that one belongs to the user whose token was revoked.
/// </summary>
public sealed class TokenRevocationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly GatewayOptions _gatewayOptions;
    private readonly IRateLimiterService _rateLimiter;

    public TokenRevocationMiddleware(RequestDelegate next, IOptions<GatewayOptions> options, IRateLimiterService rateLimiter)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _gatewayOptions = options.Value;
        _rateLimiter = rateLimiter;
    }

    public async Task InvokeAsync(HttpContext context, ITokenRevocationService? revocationService)
    {
        if (context.User?.Identity?.IsAuthenticated == true && revocationService != null)
        {
            var unavailable = false;
            var revoked = false;
            try
            {
                revoked = await revocationService.IsRevokedAsync(context.User, context.RequestAborted).ConfigureAwait(false);
            }
            catch (TokenRevocationUnavailableException)
            {
                // SR-L-10: fail closed. The revocation status is unknown, so the pipeline must not run.
                unavailable = true;
            }

            if ((unavailable || revoked) && !await PreAuthIpBudget.TryChargeDeferredAsync(context, _gatewayOptions, _rateLimiter).ConfigureAwait(false))
            {
                return;
            }

            if (unavailable)
            {
                context.Response.Headers.RetryAfter = "5";
                await ApiProblems.WriteAsync(context, StatusCodes.Status503ServiceUnavailable, ApiErrorCodes.TokenRevocationUnavailable, "Token revocation status is temporarily unavailable.", context.RequestAborted).ConfigureAwait(false);
                return;
            }

            if (revoked)
            {
                await ApiProblems.WriteAsync(context, StatusCodes.Status401Unauthorized, ApiErrorCodes.TokenRevoked, "Authentication token has been revoked.", context.RequestAborted).ConfigureAwait(false);
                return;
            }
        }

        await _next(context).ConfigureAwait(false);
    }
}
