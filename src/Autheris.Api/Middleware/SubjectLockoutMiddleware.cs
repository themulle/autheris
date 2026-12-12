using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using System;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Identity;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Tenancy;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Autheris.Api.Middleware;

public sealed class SubjectLockoutMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<SubjectLockoutMiddleware> _logger;

    public SubjectLockoutMiddleware(RequestDelegate next, ILogger<SubjectLockoutMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context, IIdentityStoreRepository? identityStore)
    {
        if (context.GetEndpoint()?.Metadata.GetMetadata<IAllowAnonymous>() is not null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        if (context.User?.Identity?.IsAuthenticated == true && identityStore != null)
        {
            var realmId = context.User.FindFirst("autheris:realm")?.Value ?? "default";
            var realm = context.RequestServices?.GetService<IIdentityRealmRegistry>()?.GetRealm(realmId);
            // The lock row is keyed by the realm's canonical user key: derive it with the resolver the identity pipeline uses, so the
            // lookup matches whatever claim mapping the authentication handler applied.
            var candidateKeys = SubjectLockLookup.CandidateKeys(context.User, realm, realmId);

            if (candidateKeys.Count > 0)
            {
                var userKey = candidateKeys[0];
                var tenantId = context.GetSecurityContext()?.ResolvedTenant
                    ?? (TenantClaimReader.Read(context.User) is { Kind: ClaimTenantKind.Valid } c ? c.Tenant : TenantId.Platform);

                bool isLocked;
                try
                {
                    isLocked = await SubjectLockLookup.IsLockedAsync(identityStore, tenantId, realmId, candidateKeys, context.RequestAborted).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    // Fail closed on store failure (AppSec requirement)
                    _logger.LogError(ex, "Failed to verify subject lockout for user {UserKey} in realm {RealmId}. Failing closed.", LogSanitizer.Sanitize(userKey), LogSanitizer.Sanitize(realmId));
                    context.Response.Headers.RetryAfter = "5";
                    await ApiProblems.WriteAsync(context, StatusCodes.Status503ServiceUnavailable, ApiErrorCodes.ServiceUnavailable, "Identity verification service is temporarily unavailable.", context.RequestAborted).ConfigureAwait(false);
                    return;
                }

                if (isLocked)
                {
                    _logger.LogWarning("Subject {UserKey} in realm {RealmId} is locked. Denying request.", LogSanitizer.Sanitize(userKey), LogSanitizer.Sanitize(realmId));
                    await ApiProblems.WriteAsync(context, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized, "The subject account has been administratively locked or deprovisioned.", context.RequestAborted).ConfigureAwait(false);
                    return;
                }
            }
        }

        await _next(context).ConfigureAwait(false);
    }
}
