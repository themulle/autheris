namespace Autheris.Api.Endpoints;

using Autheris.Application.Governance.Ownership;
using Autheris.Api.Errors;
using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

public static class HitLEndpoints
{
    public sealed record ApproveTicketRequest(string ApprovalId, string? TotpCode = null);
    public sealed record ApproveTicketByIdRequest(string? TotpCode = null);
    public sealed record RejectTicketRequest(string ApprovalId, string? Reason);

    /// <summary>Pending ticket as listed to approvers: the ticket fields plus the canonical <c>datasetId</c> (<c>targetTable</c> is kept).</summary>
    public sealed record HitLPendingItem(
        string ApprovalId,
        string ToolName,
        string TenantId,
        string RequesterSid,
        string DatasetId,
        TableIdentifier TargetTable,
        string? Justification,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt,
        HitLApprovalStatus Status,
        string? ApproverSid,
        string? RejectionReason,
        string? ItsmTicketId,
        string? ItsmTicketUrl,
        string? Signature)
    {
        public static HitLPendingItem From(HitLApprovalTicket t) => new(
            t.ApprovalId, t.ToolName, t.TenantId, t.RequesterSid, Autheris.Domain.Common.DatasetId.Format(t.TargetTable), t.TargetTable,
            t.Justification, t.CreatedAt, t.ExpiresAt, t.Status, t.ApproverSid, t.RejectionReason, t.ItsmTicketId, t.ItsmTicketUrl, t.Signature);
    }

    public static IEndpointRouteBuilder MapHitLEndpoints(this IEndpointRouteBuilder app)
    {
        // F-AI-05: HitL Step-Up Approval Endpoints
        app.MapGet("/api/governance/hitl/pending", (
            HttpContext context,
            IHitLStepUpApprovalService hitlService,
            IOptions<GatewayOptions> options) =>
        {
            if (!options.Value.HitLStepUp.Enabled)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
            }

            // Only approvers may list tickets, and only those of the request tenant (own tenant, or the header tenant of a ClusterAdmin).
            if (!EndpointSecurity.IsRequestApprover(context))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var tickets = hitlService.GetPendingTickets(EndpointSecurity.GetRequestTenant(context).Value);
            return Results.Ok(tickets.Select(HitLPendingItem.From).ToList());
        }).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.ConsentRequested);

        app.MapPost("/api/governance/hitl/approve", async (
            ApproveTicketRequest request,
            HttpContext context,
            IHitLStepUpApprovalService hitlService,
            IOptions<GatewayOptions> options) =>
        {
            if (!options.Value.HitLStepUp.Enabled)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
            }

            if (!EndpointSecurity.IsRequestApprover(context) || string.IsNullOrWhiteSpace(request.ApprovalId))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var approver = BuildApproverContext(context);
            if (approver == null)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var forbidden = await EnsureTableApproverAsync(context, hitlService, request.ApprovalId, approver).ConfigureAwait(false);
            if (forbidden != null)
            {
                return forbidden;
            }

            var result = await hitlService.ApproveStepUpRequestAsync(request.ApprovalId, approver, request.TotpCode, context.RequestAborted);
            return result.IsApproved ? Results.Ok(result) : Results.BadRequest(result);
        }).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved);

        app.MapPost("/api/governance/hitl/tickets/{ticketId}/approve", async (
            string ticketId,
            ApproveTicketByIdRequest? body,
            HttpContext context,
            IHitLStepUpApprovalService hitlService,
            IOptions<GatewayOptions> options) =>
        {
            if (!options.Value.HitLStepUp.Enabled)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
            }

            if (!EndpointSecurity.IsRequestApprover(context) || string.IsNullOrWhiteSpace(ticketId))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var approver = BuildApproverContext(context);
            if (approver == null)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var forbidden = await EnsureTableApproverAsync(context, hitlService, ticketId, approver).ConfigureAwait(false);
            if (forbidden != null)
            {
                return forbidden;
            }

            var result = await hitlService.ApproveStepUpRequestAsync(ticketId, approver, body?.TotpCode, context.RequestAborted);
            return result.IsApproved ? Results.Ok(result) : Results.BadRequest(result);
        }).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved);

        app.MapPost("/api/governance/hitl/reject", async (
            RejectTicketRequest request,
            HttpContext context,
            IHitLStepUpApprovalService hitlService,
            IOptions<GatewayOptions> options) =>
        {
            if (!options.Value.HitLStepUp.Enabled)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
            }

            if (!EndpointSecurity.IsRequestApprover(context) || string.IsNullOrWhiteSpace(request.ApprovalId))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var approver = BuildApproverContext(context);
            if (approver == null)
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            var forbidden = await EnsureTableApproverAsync(context, hitlService, request.ApprovalId, approver).ConfigureAwait(false);
            if (forbidden != null)
            {
                return forbidden;
            }

            var result = await hitlService.RejectStepUpRequestAsync(request.ApprovalId, approver, request.Reason, context.RequestAborted);
            return Results.Ok(result);
        }).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.ConsentDenied);

        return app;
    }

    /// <summary>
    /// SEC C-05: Approver identity is derived with the same function as the requester identity (<c>GetUserSid()</c>);
    /// all further identifiers (oid, sub, upn, NameIdentifier, PrimarySid ...) are passed on for the self-approval check.
    /// </summary>
    internal static HitLApproverContext? BuildApproverContext(HttpContext context)
    {
        var securityContext = EndpointSecurity.GetSecurityContext(context);
        var principal = context.User;
        var approverSid = securityContext != null ? securityContext.UserSid.Value : principal.GetUserSid()?.Value;
        if (string.IsNullOrWhiteSpace(approverSid))
        {
            return null;
        }

        var identifiers = principal.GetUserIdentifiers().ToList();
        var tenant = (securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(context)).Value;
        var isClusterAdmin = securityContext?.IsClusterAdmin ?? EndpointSecurity.IsClusterAdmin(principal);
        return new HitLApproverContext(approverSid, identifiers, tenant, isClusterAdmin);
    }

    /// <summary>
    /// SEC C-05: Non-global approvers (DataSteward/DataOwner) must additionally be registered owner or delegate
    /// of the ticket's target table. Canonical ClusterAdmin is exempt (OD-9).
    /// </summary>
    internal static async Task<IResult?> EnsureTableApproverAsync(
        HttpContext context,
        IHitLStepUpApprovalService hitlService,
        string approvalId,
        HitLApproverContext approver)
    {
        if (EndpointSecurity.IsGlobalGovernanceAdmin(context.User))
        {
            return null;
        }

        var ticket = await hitlService.GetTicketAsync(approvalId, context.RequestAborted);
        if (ticket == null ||
            (!approver.IsCrossTenantAdmin &&
             (string.IsNullOrWhiteSpace(approver.TenantId) ||
              !string.Equals(ticket.TenantId, approver.TenantId, StringComparison.OrdinalIgnoreCase))))
        {
            // MCP-12: fail closed. A missing ticket (unknown, foreign tenant or a transient cluster-state error) must never
            // skip the ownership check; unknown and foreign tickets share one answer (no existence oracle).
            return Results.NotFound();
        }

        var ownershipRepository = context.RequestServices.GetService<IContainerOwnership>();
        if (ownershipRepository == null)
        {
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        }

        var isAuthorized = await ownershipRepository
            .IsAuthorizedApproverForTableAsync(ticket.TargetTable, new Sid(approver.ApproverSid), context.RequestAborted)
            .ConfigureAwait(false);

        return isAuthorized ? null : Results.StatusCode(StatusCodes.Status403Forbidden);
    }
}
