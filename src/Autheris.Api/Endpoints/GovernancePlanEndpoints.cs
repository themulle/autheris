namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// REST endpoints for Two-Phase Access Planning and Confirmation (ADR-03, ADR-05, R-60 to R-64).
/// </summary>
public static class GovernancePlanEndpoints
{
    public static IEndpointRouteBuilder MapGovernancePlanEndpoints(this IEndpointRouteBuilder app)
    {
        // 1. Plan Access: generates preview diffs and warnings without mutating state (R-60)
        app.MapPost("/api/v1/governance/plans", async (
            AdminPlanAccessRequest? request,
            HttpContext context,
            IAccessPlanningService planningService,
            CancellationToken ct) => await HandlePlanAsync(request, context, planningService, ct).ConfigureAwait(false)).RequireAuthorization(GatewayPolicies.GovernanceAdmin).WithAudit(AuditLevel.Full, AuditEventTypes.ConsentRequested).WithIdempotencyKey();

        // 2. Get Plan by ID
        app.MapGet("/api/v1/governance/plans/{planId}", HandleGetAsync).RequireAuthorization(GatewayPolicies.GovernanceAdmin).WithAudit(AuditLevel.Summarized, AuditEventTypes.AccessPlanRead);

        // 3. Confirm Plan with TOTP 2FA: issues HMAC-signed confirmation token (ADR-03, ADR-05, R-62)
        app.MapPost("/api/v1/governance/plans/{planId}/confirm", HandleConfirmAsync).RequireAuthorization(GatewayPolicies.GovernanceAdmin).WithAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved).WithIdempotencyKey();

        // 4. Apply Access Plan: requires valid confirmation token
        app.MapPost("/api/v1/governance/plans/{planId}/apply", HandleApplyAsync).RequireAuthorization(GatewayPolicies.GovernanceAdmin).WithAudit(AuditLevel.Full, AuditEventTypes.ConsentApproved).WithIdempotencyKey();

        return app;
    }

    internal static async Task<IResult> HandlePlanAsync(
        AdminPlanAccessRequest? request,
        HttpContext context,
        IAccessPlanningService planningService,
        CancellationToken ct)
    {
        var adminSid = ResolveAdminSid(context);
        if (string.IsNullOrWhiteSpace(adminSid))
        {
            return ApiProblems.Unauthorized(httpContext: context);
        }

        if (request == null || string.IsNullOrWhiteSpace(request.DatasetId) || request.Grants == null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.GovernancePlanInvalid, "DatasetId and Grants are required.", context);
        }

        try
        {
            var result = await planningService.PlanAccessAsync(request, adminSid, context.User, ct).ConfigureAwait(false);
            return Results.Ok(result);
        }
        catch (Exception ex) when (ex is SecurityException or GrantPolicyViolationException or ArgumentException)
        {
            return ToProblem(ex, context);
        }
    }

    /// <summary>The answer to a refused plan step: a grant rule by its code, everything else by a fixed text.</summary>
    private static IResult ToProblem(Exception exception, HttpContext context)
    {
        var (code, problem) = exception switch
        {
            SecurityException => (ApiErrorCodes.AccessDenied, ApiProblems.Forbidden(
                ApiErrorCodes.AccessDenied, "Access to this resource is denied by gateway security policy.", context)),
            GrantPolicyViolationException refused => (refused.ErrorCode, ApiProblems.BadRequest(
                refused.ErrorCode, "The grant violates the grant rules.", context,
                new Dictionary<string, object?>(StringComparer.Ordinal) { ["maxValidTo"] = refused.MaxValidTo })),
            _ => (ApiErrorCodes.GovernancePlanInvalid, ApiProblems.BadRequest(
                ApiErrorCodes.GovernancePlanInvalid, "The governance plan request is invalid.", context))
        };
        ApiProblems.LogFailure(context, exception, code);
        return problem;
    }

    internal static async Task<IResult> HandleGetAsync(
        string planId,
        HttpContext context,
        IAccessPlanningService planningService,
        CancellationToken ct)
    {
        var plan = await planningService.GetPlanAsync(planId, ct).ConfigureAwait(false);
        if (plan == null)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The plan was not found or has expired.");
        }

        if (!Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(context.User))
        {
            var adminSid = ResolveAdminSid(context);
            if (!string.Equals(plan.AdminSid, adminSid, StringComparison.OrdinalIgnoreCase))
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The plan was not found or has expired.");
            }
        }

        return Results.Ok(plan);
    }

    private static string? ResolveAdminSid(HttpContext context)
    {
        var securityContext = EndpointSecurity.GetSecurityContext(context);
        if (securityContext != null && !string.IsNullOrWhiteSpace(securityContext.UserSid.Value))
        {
            return securityContext.UserSid.Value;
        }

        return context.User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
            ?? context.User.FindFirst("sub")?.Value;
    }

    internal static async Task<IResult> HandleConfirmAsync(
        string planId,
        AdminConfirmPlanRequest? request,
        HttpContext context,
        IAccessPlanningService planningService,
        CancellationToken ct)
    {
        var adminSid = ResolveAdminSid(context);
        if (string.IsNullOrWhiteSpace(adminSid))
        {
            return ApiProblems.Unauthorized(httpContext: context);
        }

        if (request == null || string.IsNullOrWhiteSpace(request.TotpCode))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.GovernancePlanInvalid, "TotpCode is required.", context);
        }

        try
        {
            var result = await planningService.ConfirmPlanAsync(planId, request.TotpCode, adminSid, ct).ConfigureAwait(false);
            return Results.Ok(result);
        }
        catch (Exception ex) when (ex is SecurityException or ArgumentException or InvalidOperationException)
        {
            return ToProblem(ex, context);
        }
    }

    internal static async Task<IResult> HandleApplyAsync(
        string planId,
        AdminApplyAccessRequest? request,
        HttpContext context,
        IAccessPlanningService planningService,
        CancellationToken ct)
    {
        var adminSid = ResolveAdminSid(context);
        if (string.IsNullOrWhiteSpace(adminSid))
        {
            return ApiProblems.Unauthorized(httpContext: context);
        }

        if (request == null || string.IsNullOrWhiteSpace(request.ConfirmationToken))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.GovernancePlanInvalid, "ConfirmationToken is required.", context);
        }

        try
        {
            var effectiveRequest = string.Equals(request.PlanId, planId, StringComparison.OrdinalIgnoreCase)
                ? request
                : request with { PlanId = planId };

            var result = await planningService.ApplyAccessAsync(effectiveRequest, adminSid, context.User, ct).ConfigureAwait(false);
            return Results.Ok(result);
        }
        catch (Exception ex) when (ex is SecurityException or ArgumentException or InvalidOperationException)
        {
            return ToProblem(ex, context);
        }
    }
}
