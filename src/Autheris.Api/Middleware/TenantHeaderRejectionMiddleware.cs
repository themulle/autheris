namespace Autheris.Api.Middleware;

using System;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

/// <summary>
/// Autheris has a single governance domain, so the former tenant selectors are refused instead of being ignored. Runs before
/// authorization, so an anonymous request is refused too, and after the rate limits. Never echoes the rejected value.
/// <list type="number">
/// <item>Any <c>X-Tenant-ID</c> request header (any casing, also empty or repeated) answers 400 <c>TENANT_HEADER_NOT_SUPPORTED</c>. The
/// Envoy ext_authz check route is exempt: it forwards the headers of the checked upstream request, which are not addressed to Autheris.</item>
/// <item>The query parameters <c>?tenant=</c> and <c>?tenantId=</c> (any spelling) answer 400 <c>INVALID_QUERY</c> on every route except
/// those whose query keys are caller-defined argument names (<see cref="CallerNamedQueryParametersMetadata"/>).</item>
/// </list>
/// </summary>
public sealed class TenantHeaderRejectionMiddleware(RequestDelegate next, IOptions<GatewayOptions> options, IRateLimiterService rateLimiter)
{
    internal const string AuditReason = "TENANT_SELECTOR_REJECTED";

    public const string TenantHeaderName = "X-Tenant-ID";

    internal const string HeaderMessage = "The X-Tenant-ID header is not supported: Autheris has a single governance domain.";

    private static readonly PathString EnvoyCheckPrefix = new("/api/v1/envoy/check");
    private static readonly string[] RetiredQuerySelectors = ["tenant", "tenantId"];

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var request = context.Request;
        if (request.Headers.ContainsKey(TenantHeaderName) && !request.Path.StartsWithSegments(EnvoyCheckPrefix, StringComparison.OrdinalIgnoreCase))
        {
            await RejectAsync(context, ApiErrorCodes.TenantHeaderNotSupported, HeaderMessage).ConfigureAwait(false);
            return;
        }

        if (FindRetiredQuerySelector(request.Query) is { } selector &&
            context.GetEndpoint()?.Metadata.GetMetadata<CallerNamedQueryParametersMetadata>() is null)
        {
            await RejectAsync(
                context,
                ApiErrorCodes.InvalidQuery,
                $"The query parameter '{selector}' is not supported: Autheris has a single governance domain.").ConfigureAwait(false);
            return;
        }

        PreAuthIpBudget.Settle(context);
        await next(context).ConfigureAwait(false);
    }

    /// <summary>
    /// The refusal is a denial of the caller, known or not: authorization did not run and nothing was read. A route family without a SID limit
    /// (SCIM, metrics) has charged nobody yet, so the refusal counts against the client IP.
    /// </summary>
    private async Task RejectAsync(HttpContext context, string code, string message)
    {
        context.Features.Get<AuditContext>()?.Deny(AuditReason, AuditEventTypes.AuthzEndpointDenied);
        if (await PreAuthIpBudget.TryChargeDeferredAsync(context, options.Value, rateLimiter).ConfigureAwait(false))
        {
            await ApiProblems.BadRequest(code, message, context).ExecuteAsync(context).ConfigureAwait(false);
        }
    }

    /// <summary>The canonical spelling of a retired tenant selector among the query keys, or null.</summary>
    internal static string? FindRetiredQuerySelector(IQueryCollection query)
    {
        if (query.Count == 0)
        {
            return null;
        }

        foreach (var key in query.Keys)
        {
            foreach (var retired in RetiredQuerySelectors)
            {
                if (string.Equals(key, retired, StringComparison.OrdinalIgnoreCase))
                {
                    return retired;
                }
            }
        }

        return null;
    }
}
