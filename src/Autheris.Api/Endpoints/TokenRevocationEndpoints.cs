namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// SEC M-14 (GAP-B): Admin endpoint to revoke a token (<c>jti</c>) or all tokens of a subject issued up to now.
/// Open WebSocket subscriptions of affected tokens are closed at the next revalidation
/// (<c>GraphQL.SubscriptionRevalidationSeconds</c>).
/// </summary>
public static class TokenRevocationEndpoints
{
    internal static readonly TimeSpan DefaultRetention = TimeSpan.FromHours(24);
    internal static readonly TimeSpan MaxRetention = TimeSpan.FromDays(30);

    public sealed record RevokeTokenRequest(string SubjectOrJti, DateTimeOffset? Until);

    public static IEndpointRouteBuilder MapTokenRevocationEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/admin/tokens/revoke", (
            RevokeTokenRequest request,
            HttpContext context,
            ITokenRevocationService revocationService,
            IAuditWriter auditWriter,
            CancellationToken ct) => RevokeAsync(request, context, revocationService, auditWriter, ct))
            .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.TokenRevoked);

        return app;
    }

    internal static async Task<IResult> RevokeAsync(
        RevokeTokenRequest request, HttpContext context, ITokenRevocationService revocationService, IAuditWriter auditWriter, CancellationToken ct)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.SubjectOrJti))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "subjectOrJti is required.");
        }

        var now = DateTimeOffset.UtcNow;
        var until = ResolveUntil(request.Until, now);
        if (until <= now)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "until must be in the future.");
        }

        // Review E-8: only a GatewayAdmin revokes every token of the subject. Other administrators write the non-admin key, which
        // never matches a GatewayAdmin token.
        bool isGatewayAdmin = Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User);
        string revocationKey = isGatewayAdmin
            ? request.SubjectOrJti
            : TokenRevocationKeys.NonAdminScoped(request.SubjectOrJti);

        await revocationService.RevokeAsync(revocationKey, until, ct).ConfigureAwait(false);

        await auditWriter.RecordAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.TokenRevoked,
            ActorSid = context.User.GetUserSid() ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = string.Empty,
            Decision = "DENY",
            TraceId = context.TraceIdentifier,
            DetailsJson = JsonSerializer.Serialize(new { subjectOrJti = request.SubjectOrJti, until, scope = isGatewayAdmin ? "global" : "non-admin"})
        }, CancellationToken.None).ConfigureAwait(false);   // the revocation is already committed: never take the request token
        context.Features.Get<AuditContext>()?.MarkHandled();

        return Results.Ok(new
        {
            revoked = request.SubjectOrJti,
            until,
            scope = isGatewayAdmin ? "global" : "non-admin",
            note = isGatewayAdmin ? null : "Does not apply to tokens of a GatewayAdmin. Use a GatewayAdmin to revoke those."
        });
    }

    internal static DateTimeOffset ResolveUntil(DateTimeOffset? requested, DateTimeOffset now)
    {
        var until = requested ?? now + DefaultRetention;
        var max = now + MaxRetention;
        return until > max ? max : until;
    }
}
