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

    public static IEndpointRouteBuilder MapHitLEndpoints(this IEndpointRouteBuilder app)
    {
        // F-AI-05: HitL Step-Up Approval Endpoints
        app.MapGet("/api/governance/hitl/pending", (
            string? tenantId,
            HttpContext context,
            IHitLStepUpApprovalService hitlService,
            IOptions<GatewayOptions> options) =>
        {
            if (!options.Value.HitLStepUp.Enabled)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "HitL step-up approval is disabled.");
            }

            // SEC C-05: Only approvers may list tickets, and only those of their own tenant.
            if (!EndpointSecurity.IsRequestApprover(context))
            {
                return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
            }

            var effectiveTenant = ResolveListingTenant(context, tenantId);
            if (effectiveTenant == null)
            {
                return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
            }

            var tickets = hitlService.GetPendingTickets(effectiveTenant);
            return Results.Ok(tickets);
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

            return await ApproveAsync(request.ApprovalId, request.TotpCode, "approvalId", context, hitlService).ConfigureAwait(false);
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

            return await ApproveAsync(ticketId, body?.TotpCode, "ticketId", context, hitlService).ConfigureAwait(false);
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

            return await RejectAsync(request.ApprovalId, request.Reason, context, hitlService).ConfigureAwait(false);
        }).RequireAuthorization().WithAudit(AuditLevel.Full, AuditEventTypes.ConsentDenied);

        return app;
    }

    /// <summary>
    /// Approval flow. Fixed order: approver role (403), then a missing identifier (400), then the approver identity and the table
    /// ownership check, so a non-approver learns nothing about the request shape.
    /// </summary>
    internal static async Task<IResult> ApproveAsync(string? approvalId, string? totpCode, string idField, HttpContext context, IHitLStepUpApprovalService hitlService)
    {
        var guard = await GuardAsync(approvalId, idField, context, hitlService).ConfigureAwait(false);
        if (guard.Failure != null)
        {
            return guard.Failure;
        }

        var result = await hitlService.ApproveStepUpRequestAsync(approvalId!, guard.Approver!, totpCode, context.RequestAborted);
        return result.IsApproved
            ? Results.Ok(result)
            : ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The approval could not be completed.", context);
    }

    internal static async Task<IResult> RejectAsync(string? approvalId, string? reason, HttpContext context, IHitLStepUpApprovalService hitlService)
    {
        var guard = await GuardAsync(approvalId, "approvalId", context, hitlService).ConfigureAwait(false);
        if (guard.Failure != null)
        {
            return guard.Failure;
        }

        var result = await hitlService.RejectStepUpRequestAsync(approvalId!, guard.Approver!, reason, context.RequestAborted);
        return Results.Ok(result);
    }

    private static async Task<(IResult? Failure, HitLApproverContext? Approver)> GuardAsync(
        string? approvalId, string idField, HttpContext context, IHitLStepUpApprovalService hitlService)
    {
        if (!EndpointSecurity.IsRequestApprover(context))
        {
            return (ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context), null);
        }

        if (string.IsNullOrWhiteSpace(approvalId))
        {
            return (ApiProblems.BadRequest(ApiErrorCodes.MissingRequiredField, $"The {idField} field is required.", context), null);
        }

        var approver = BuildApproverContext(context);
        if (approver == null)
        {
            return (ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context), null);
        }

        var forbidden = await EnsureTableApproverAsync(context, hitlService, approvalId, approver).ConfigureAwait(false);
        return (forbidden, approver);
    }

    /// <summary>
    /// SEC C-05: Tenant used for listing pending tickets. Without a query tenant the caller's own tenant is used
    /// (never "all tenants"). A foreign tenant is only allowed for ClusterAdmin. Returns null when forbidden.
    /// </summary>
    internal static string? ResolveListingTenant(HttpContext context, string? requestedTenant)
    {
        var securityContext = EndpointSecurity.GetSecurityContext(context);
        var ownTenant = (securityContext?.TenantId ?? EndpointSecurity.GetRequestTenant(context)).Value;
        if (string.IsNullOrWhiteSpace(requestedTenant) ||
            string.Equals(requestedTenant.Trim(), ownTenant, StringComparison.OrdinalIgnoreCase))
        {
            return ownTenant;
        }

        var isClusterAdmin = securityContext?.IsClusterAdmin ?? EndpointSecurity.IsClusterAdmin(context.User);
        return isClusterAdmin ? requestedTenant.Trim() : null;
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
            return ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "The requested resource was not found.");
        }

        var ownershipRepository = context.RequestServices.GetService<IContainerOwnership>();
        if (ownershipRepository == null)
        {
            return ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
        }

        var isAuthorized = await ownershipRepository
            .IsAuthorizedApproverForTableAsync(ticket.TargetTable, new Sid(approver.ApproverSid), context.RequestAborted)
            .ConfigureAwait(false);

        return isAuthorized ? null : ApiProblems.Forbidden(ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context);
    }
}
