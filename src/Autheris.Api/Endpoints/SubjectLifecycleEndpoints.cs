namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Identity.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

using Autheris.Api.Extensions;
using Autheris.Domain.Audit;

public static class SubjectLifecycleEndpoints
{
    public sealed record DeprovisionRequest(string UserKey, string RealmId, string Reason);

    public static IEndpointRouteBuilder MapSubjectLifecycleEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/lifecycle")
            .RequireAuthorization(GatewayPolicies.GovernanceAdmin);

        group.MapPost("/deprovision", DeprovisionAsync).WithAudit(AuditLevel.Full, AuditEventTypes.TokenRevoked);

        group.MapGet("/locks/{realmId}/{userKey}", async (
            string realmId,
            string userKey,
            HttpContext httpContext,
            IIdentityStoreRepository identityStore,
            CancellationToken ct) =>
        {
            var isLocked = await identityStore.IsSubjectLockedAsync(EndpointSecurity.GetRequestTenant(httpContext), realmId, userKey, ct).ConfigureAwait(false);
            return Results.Ok(new { userKey, realmId, isLocked });
        }).WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);

        group.MapDelete("/locks/{realmId}/{userKey}", async (
            string realmId,
            string userKey,
            HttpContext httpContext,
            IIdentityStoreRepository identityStore,
            CancellationToken ct) =>
        {
            await identityStore.RemoveLockAsync(EndpointSecurity.GetRequestTenant(httpContext), realmId, userKey, ct).ConfigureAwait(false);
            return Results.NoContent();
        }).WithAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        return app;
    }

    /// <summary>
    /// Deprovisions and locks a subject of the request tenant. Only a canonical ClusterAdmin revokes the subject's tokens in every
    /// tenant; for every other administrator the revocation is bound to the request tenant.
    /// </summary>
    internal static async Task<IResult> DeprovisionAsync(
        DeprovisionRequest request,
        HttpContext httpContext,
        IIdentityDeprovisioningService deprovisioningService,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request?.UserKey) || string.IsNullOrWhiteSpace(request?.RealmId))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "userKey and realmId are required.");
        }

        var initiatorSid = httpContext.User.GetUserSid() ?? new Sid("ADMIN");
        await deprovisioningService.DeprovisionAsync(
            EndpointSecurity.GetRequestTenant(httpContext),
            request.RealmId,
            request.UserKey,
            request.Reason ?? "Administrative deprovisioning",
            initiatorSid,
            EndpointSecurity.IsCanonicalClusterAdmin(httpContext.User),
            ct).ConfigureAwait(false);

        return Results.NoContent();
    }
}
