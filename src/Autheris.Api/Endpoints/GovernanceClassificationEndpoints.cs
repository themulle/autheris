namespace Autheris.Api.Endpoints;

using Autheris.Api.Endpoints.Approvals;
using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Tenancy;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>
/// REST endpoints enabling automated scripts (Python, PowerShell, ServiceNow, Airflow)
/// and web cockpits to trigger table classifications, submit reviews, and transition governance proposals.
/// </summary>
public static class GovernanceClassificationEndpoints
{
    private const string ProposalOfRequestTenant = "The handler decides the reviewer authority; the proposal belongs to the request tenant.";

    public static IEndpointRouteBuilder MapGovernanceClassificationEndpoints(this IEndpointRouteBuilder app)
    {
        // 1. Trigger Table Pre-Classification (Deterministic or AI-assisted)
        app.MapPost("/api/v1/governance/classification/classify-table", async (
            TableClassificationContext context,
            IClassificationEngine engine,
            IClassificationWorkflowStateMachine stateMachine,
            IClassificationProposalStore store,
            HttpContext httpContext,
            CancellationToken ct) =>
        {
            var requestTenant = EndpointSecurity.GetRequestTenant(httpContext);
            context = context with { TenantId = requestTenant };

            var proposal = await engine.ClassifyTableAsync(context, ct).ConfigureAwait(false);

            // Record the proposer so a requester can never decide an own downgrade.
            var proposerSid = httpContext.User.GetUserSid();
            if (proposerSid != null && !string.IsNullOrWhiteSpace(proposerSid.Value.Value))
            {
                proposal = proposal with { ProposedBySid = proposerSid.Value.Value };
                await store.SaveProposalAsync(proposal, ct).ConfigureAwait(false);
            }

            // Check if eligible for Zero-Touch Auto-Approval
            if (stateMachine.CanZeroTouchAutoApprove(proposal))
            {
                var autoApproveDecisions = new List<ColumnClassificationDecision>(proposal.Columns.Count);
                foreach (var col in proposal.Columns)
                {
                    autoApproveDecisions.Add(new ColumnClassificationDecision(
                        col.ColumnName,
                        "ACCEPT_PROPOSAL",
                        col.ProposedSensitivityKey,
                        col.ProposedSensitivityRank,
                        col.ProposedMaskingRule,
                        "Zero-Touch Auto-Approved"));
                }

                var autoRequest = new TableClassificationApprovalRequest(
                    proposal.ProposalId,
                    proposal.TableIdentifier,
                    new Sid("SYSTEM_AUTO_APPROVER"),
                    "DATA_OWNER",
                    "APPROVE",
                    autoApproveDecisions,
                    OverallComment: "Zero-Touch Low-Risk Auto-Approved by Policy",
                    TenantId: requestTenant,
                    Caller: httpContext.User);

                var transitionResult = await stateMachine.TransitionAsync(proposal, autoRequest, ct).ConfigureAwait(false);

                if (transitionResult.Success)
                {
                    proposal = await store.GetProposalByIdAsync(proposal.ProposalId, requestTenant, ct).ConfigureAwait(false)
                               ?? proposal with { Status = transitionResult.NewStatus };
                }
            }

            return Results.Ok(proposal);
        }).RequireAuthorization(GatewayPolicies.GovernanceAdmin).WithAudit(AuditLevel.Full, AuditEventTypes.ClassificationProposed);

        // 4. Get Proposal Details by Proposal ID
        app.MapGet("/api/v1/governance/classification/proposals/{proposalId:guid}", async (
            Guid proposalId,
            HttpContext httpContext,
            IClassificationProposalStore store,
            IGovernanceCapabilities? capabilities = null,
            IGovernanceDomainRepository? domainRepository = null,
            ITableMetadataRepository? tableMetadataRepository = null,
            CancellationToken ct = default) =>
        {
            var tenant = EndpointSecurity.GetRequestTenant(httpContext);
            var proposal = await store.GetProposalByIdAsync(proposalId, tenant, ct).ConfigureAwait(false);
            if (proposal == null)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The proposal was not found.", httpContext);
            }

            var identity = await ResolveReviewerAsync(httpContext, proposal, capabilities, domainRepository, tableMetadataRepository, ct).ConfigureAwait(false);
            if (identity.Error != null)
            {
                return identity.Error;
            }

            return Results.Ok(proposal);
        }).RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
          .WithSingleTenantScope(ProposalOfRequestTenant)
          .WithAudit(AuditLevel.Summarized, AuditEventTypes.ClassificationProposed);

        // 5. Decide a proposal: one decision by a Data Governance member or the data owner, APPROVE or REJECT.
        app.MapPost("/api/v1/governance/classification/proposals/{proposalId:guid}/decision", DecideProposalAsync)
            .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
            .WithSingleTenantScope(ProposalOfRequestTenant)
            .WithAudit(AuditLevel.Full, AuditEventTypes.ClassificationTransitioned).WithIdempotencyKey();

        // 7. Inspect Current Active Governance WORM Configuration Hash
        app.MapGet("/api/v1/governance/classification/config-hash", (
            IWormConfigurationAuditService auditService) =>
        {
            return Results.Ok(new
            {
                CurrentConfigHash = auditService.CurrentConfigHash ?? "UNINITIALIZED",
                TimestampUtc = DateTimeOffset.UtcNow
            });
        }).RequireAuthorization().WithAudit(AuditLevel.Summarized, AuditEventTypes.GovernanceConfigHashRead);

        return app;
    }

    private const int MaxFreeTextLength = 4000;
    private const int MaxStepUpTokenLength = 4096;

    /// <summary>
    /// Decides one proposal. The proposal lookup (404) and the reviewer gate (403) run before the body is read; the action is parsed
    /// only afterwards and both outcomes share the same gate.
    /// </summary>
    internal static async Task<IResult> DecideProposalAsync(
        Guid proposalId,
        HttpContext httpContext,
        IClassificationProposalStore store,
        IClassificationWorkflowStateMachine stateMachine,
        IGovernanceCapabilities? capabilities = null,
        IGovernanceDomainRepository? domainRepository = null,
        ITableMetadataRepository? tableMetadataRepository = null,
        CancellationToken ct = default)
    {
        var transitionTenant = EndpointSecurity.GetRequestTenant(httpContext);
        var proposal = await store.GetProposalByIdAsync(proposalId, transitionTenant, ct).ConfigureAwait(false);
        if (proposal == null)
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "The proposal was not found.", httpContext);
        }

        var identity = await ResolveReviewerAsync(httpContext, proposal, capabilities, domainRepository, tableMetadataRepository, ct).ConfigureAwait(false);
        if (identity.Error != null)
        {
            return identity.Error;
        }

        var (payload, bodyError) = await ApprovalDecisionRequest.ReadAsync<ClassificationDecisionPayload>(httpContext, ct).ConfigureAwait(false);
        if (payload == null)
        {
            return bodyError!;
        }

        if (!ApprovalDecisionRequest.TryReadAction(httpContext, payload.Action, out var action, out var actionError))
        {
            return actionError!;
        }

        if (!ClientIdentityMatches(payload.ReviewerSid, payload.ReviewerRole, identity))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "ReviewerSid/ReviewerRole are derived from the authenticated principal and must not be supplied.", httpContext);
        }

        if (!ApprovalDecisionRequest.TryNormalizeText(payload.Reason, MaxFreeTextLength, out var reason) ||
            !ApprovalDecisionRequest.TryNormalizeText(payload.OverallComment, MaxFreeTextLength, out var comment) ||
            !ApprovalDecisionRequest.TryNormalizeText(payload.Justification, MaxFreeTextLength, out var justification) ||
            (payload.StepUpAuthToken is { Length: > MaxStepUpTokenLength }))
        {
            return ApprovalDecisionRequest.BadRequest(httpContext);
        }

        // The former rejection body required a reason; a REJECT keeps that contract through reason or overallComment.
        if (action == ApprovalAction.Reject && string.IsNullOrWhiteSpace(string.IsNullOrWhiteSpace(reason) ? comment : reason))
        {
            return ApprovalDecisionRequest.BadRequest(httpContext);
        }

        var request = action == ApprovalAction.Reject
            ? new TableClassificationApprovalRequest(
                proposal.ProposalId,
                proposal.TableIdentifier,
                identity.Sid,
                identity.Role!,
                ApprovalActions.RejectWire,
                Array.Empty<ColumnClassificationDecision>(),
                OverallComment: string.IsNullOrWhiteSpace(reason) ? comment : reason,
                TenantId: transitionTenant,
                Caller: httpContext.User)
            : new TableClassificationApprovalRequest(
                proposal.ProposalId,
                proposal.TableIdentifier,
                identity.Sid,
                identity.Role!,
                ApprovalActions.ApproveWire,
                payload.ColumnDecisions ?? Array.Empty<ColumnClassificationDecision>(),
                OverallComment: comment,
                Justification: justification,
                StepUpAuthToken: payload.StepUpAuthToken,
                TenantId: transitionTenant,
                Caller: httpContext.User);

        var result = await stateMachine.TransitionAsync(proposal, request, ct).ConfigureAwait(false);
        if (result.SkippedColumns.Count > 0)
        {
            httpContext.Features.Get<AuditContext>()?.AdditionalDetails["skipped_columns"] =
                result.SkippedColumns.Select(static c => new { column = c.Column, reason = c.Reason }).ToArray();
        }

        return result.Success ? Results.Ok(result) : Results.BadRequest(result);
    }

    private static bool ClientIdentityMatches(string? clientSid, string? clientRole, ReviewerIdentity identity) =>
        (string.IsNullOrWhiteSpace(clientSid) || string.Equals(clientSid, identity.Sid.Value, StringComparison.OrdinalIgnoreCase)) &&
        (string.IsNullOrWhiteSpace(clientRole) || string.Equals(clientRole, identity.Role, StringComparison.OrdinalIgnoreCase));

    internal readonly record struct ReviewerIdentity(Sid Sid, string? Role, IResult? Error);

    /// <summary>
    /// Derives the reviewer SID and workflow role from the authenticated principal and the proposal stage.
    /// A Data Governance member decides as <c>DATA_GOVERNANCE_REVIEWER</c>; an owner-capable caller decides as <c>DATA_OWNER</c> and
    /// needs an exact, non-empty <c>DataOwnerSid</c> match (fail closed: an unset owner denies every non-governance caller).
    /// </summary>
    internal static async Task<ReviewerIdentity> ResolveReviewerAsync(
        HttpContext httpContext,
        TableClassificationProposal proposal,
        IGovernanceCapabilities? capabilities,
        IGovernanceDomainRepository? domainRepository,
        ITableMetadataRepository? tableMetadataRepository,
        CancellationToken ct)
    {
        var user = httpContext.User;
        var callerSid = user.GetUserSid();
        if (callerSid == null || string.IsNullOrWhiteSpace(callerSid.Value.Value))
        {
            return new ReviewerIdentity(default, null, ApiProblems.Unauthorized(httpContext: httpContext));
        }

        var tenant = EndpointSecurity.GetRequestTenant(httpContext);
        if (proposal.TenantId is { } proposalTenant &&
            !string.Equals(proposalTenant.Value, tenant.Value, StringComparison.OrdinalIgnoreCase))
        {
            return new ReviewerIdentity(default, null, ApiProblems.Forbidden(httpContext: httpContext));
        }

        var isGovernance = GatewayPolicies.HasRequestRole(httpContext, Autheris.Domain.Security.GatewayRole.GovernanceAdmin) || EndpointSecurity.IsGlobalGovernanceAdmin(user);
        var isOwnerCapable = isGovernance;
        if (!isOwnerCapable && capabilities is not null)
        {
            var containerRef = ContainerDefaults.Unassigned.Container;
            if (tableMetadataRepository is not null && domainRepository is not null)
            {
                var tableMeta = await tableMetadataRepository.GetTableMetadataAsync(proposal.TableIdentifier, ct).ConfigureAwait(false);
                if (tableMeta is not null)
                {
                    var defaults = await domainRepository.GetContainerForTableAsync(tenant, tableMeta.Table.Id, ct).ConfigureAwait(false);
                    if (defaults.IsValid)
                    {
                        containerRef = defaults.Container;
                    }
                }
            }

            var callerCtx = httpContext.Items.TryGetValue(SecurityPrincipalContext.ItemKey, out var item) &&
                            item is SecurityPrincipalContext
                ? EndpointSecurity.GetSecurityContext(httpContext)
                : SecurityPrincipalContext.FromPrincipal(user, tenant);
            if (callerCtx.ResolvedTenant is null)
            {
                callerCtx = callerCtx with { ResolvedTenant = tenant };
            }

            isOwnerCapable = await capabilities.CanClassifyAsync(callerCtx, containerRef, tenant, ct).ConfigureAwait(false);
        }

        // Single approval (Amendment 2): one Data Governance member or the data owner decides; there is no second stage and no
        // compliance-only reviewer any more (a compliance role without one of these capacities is refused, fail closed).
        string? role = isGovernance ? "DATA_GOVERNANCE_REVIEWER" : isOwnerCapable ? "DATA_OWNER" : null;
        if (role == null)
        {
            return new ReviewerIdentity(default, null, ApiProblems.Forbidden(httpContext: httpContext));
        }

        if (role == "DATA_OWNER" &&
            (string.IsNullOrWhiteSpace(proposal.DataOwnerSid) ||
             !string.Equals(proposal.DataOwnerSid, callerSid.Value.Value, StringComparison.OrdinalIgnoreCase)))
        {
            return new ReviewerIdentity(default, null, ApiProblems.Forbidden(httpContext: httpContext));
        }

        return new ReviewerIdentity(callerSid.Value, role, null);
    }
}

/// <summary>
/// Body of a proposal decision: <c>action</c> is <c>APPROVE</c> or <c>REJECT</c>. Reviewer identity members are derived from the
/// authenticated principal and refused with 400 when they disagree.
/// </summary>
public sealed record ClassificationDecisionPayload(
    string? Action,
    IReadOnlyList<ColumnClassificationDecision>? ColumnDecisions = null,
    string? Reason = null,
    string? OverallComment = null,
    string? Justification = null,
    string? StepUpAuthToken = null,
    string? ReviewerSid = null,
    string? ReviewerRole = null);
