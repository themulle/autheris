namespace Autheris.Api.Endpoints;

using Autheris.Application.Governance.Ownership;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Api.Errors;
using System;
using System.Linq;
using System.Threading;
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
    /// <summary>Body of a ticket decision: <c>action</c> is <c>APPROVE</c> or <c>REJECT</c>; <c>totpCode</c> applies to APPROVE, <c>reason</c> to REJECT.</summary>
    public sealed record HitLDecisionRequest(string? Action, string? Reason = null, string? TotpCode = null);

    private const int MaxReasonLength = 512;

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
        // One decision sub-resource per ticket: the action is part of the body, the gate is shared by both outcomes.
        app.MapPost("/api/v1/governance/hitl/tickets/{ticketId}/decision", DecideTicketAsync)
            .RequireAuthorization()
            .WithSingleTenantScope("The handler decides the approver authority; the ticket belongs to the request tenant.")
            .WithAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved).WithIdempotencyKey();

        return app;
    }

    /// <summary>
    /// Decides one ticket. The approver gate runs first and is identical for both actions; the body is read and the action
    /// is parsed only afterwards, so a caller who may not decide never learns anything about the request shape.
    /// </summary>
    internal static async Task<IResult> DecideTicketAsync(
        string ticketId,
        HttpContext context,
        IHitLStepUpApprovalService hitlService,
        IOptions<GatewayOptions> options)
    {
        if (!options.Value.HitLStepUp.Enabled)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
        }

        if (!EndpointSecurity.IsRequestApprover(context) || string.IsNullOrWhiteSpace(ticketId))
        {
            return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
        }

        var approver = BuildApproverContext(context);
        if (approver == null)
        {
            return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
        }

        var forbidden = await EnsureTableApproverAsync(context, hitlService, ticketId, approver).ConfigureAwait(false);
        if (forbidden != null)
        {
            return forbidden;
        }

        var (body, bodyError) = await ApprovalDecisionRequest.ReadAsync<HitLDecisionRequest>(context, context.RequestAborted).ConfigureAwait(false);
        if (body == null)
        {
            return bodyError!;
        }

        if (!ApprovalDecisionRequest.TryReadAction(context, body.Action, out var action, out var actionError))
        {
            return actionError!;
        }

        if (!ApprovalDecisionRequest.IsAcceptableTotp(body.TotpCode) ||
            !ApprovalDecisionRequest.TryNormalizeText(body.Reason, MaxReasonLength, out var reason))
        {
            return ApprovalDecisionRequest.BadRequest(context);
        }

        if (action == ApprovalAction.Reject)
        {
            var rejected = await hitlService.RejectStepUpRequestAsync(ticketId, approver, reason, context.RequestAborted).ConfigureAwait(false);
            switch (rejected.Outcome)
            {
                case HitLDecisionOutcome.Applied:
                    ApprovalDecisionRequest.SetAuditType(context, AuditEventTypes.ConsentDenied);
                    return Results.Ok(rejected);
                case HitLDecisionOutcome.NotFound:
                    return ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The requested resource was not found.");
                default:
                    // Nothing was rejected (decided earlier, locked by another node, or an unclassified answer): a conflict, never audited as a denial.
                    if (rejected.Outcome == HitLDecisionOutcome.Contended)
                    {
                        context.Response.Headers.RetryAfter = "1";
                    }

                    return ApiProblems.Conflict(ApiErrorCodes.Conflict, "The ticket cannot be rejected in its current state.", context);
            }
        }

        var result = await hitlService.ApproveStepUpRequestAsync(ticketId, approver, body.TotpCode, context.RequestAborted).ConfigureAwait(false);
        return result.IsApproved
            ? Results.Ok(result)
            : ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The approval could not be completed.", context);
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
        if (ticket == null || !IsInApproverTenant(ticket, approver))
        {
            // MCP-12: fail closed. A missing ticket (unknown, foreign tenant or a transient cluster-state error) must never
            // skip the ownership check; unknown and foreign tickets share one answer (no existence oracle).
            return ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The requested resource was not found.");
        }

        return await MayDecideTicketAsync(context, ticket, approver, context.RequestAborted).ConfigureAwait(false)
            ? null
            : ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
    }

    private static bool IsInApproverTenant(HitLApprovalTicket ticket, HitLApproverContext approver) =>
        approver.IsCrossTenantAdmin ||
        (!string.IsNullOrWhiteSpace(approver.TenantId) &&
         string.Equals(ticket.TenantId, approver.TenantId, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// SEC C-05: whether the approver may decide this ticket: canonical ClusterAdmin, or a ticket of the approver's own tenant
    /// whose target table the approver owns (or is a delegate of). Fails closed without an ownership repository.
    /// </summary>
    internal static async Task<bool> MayDecideTicketAsync(
        HttpContext context,
        HitLApprovalTicket ticket,
        HitLApproverContext approver,
        CancellationToken ct)
    {
        if (EndpointSecurity.IsGlobalGovernanceAdmin(context.User))
        {
            return true;
        }

        if (!IsInApproverTenant(ticket, approver))
        {
            return false;
        }

        var ownershipRepository = context.RequestServices.GetService<IContainerOwnership>();
        if (ownershipRepository == null)
        {
            return false;
        }

        return await ownershipRepository
            .IsAuthorizedApproverForTableAsync(ticket.TargetTable, new Sid(approver.ApproverSid), ct)
            .ConfigureAwait(false);
    }
}
