namespace Autheris.Application.Mcp.Interfaces;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IHitLStepUpApprovalService
{
    Task<HitLApprovalResult> RequestStepUpApprovalAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default);

    /// <summary>
    /// Approves a ticket with full approver context (all identifiers + tenant binding).
    /// Supports optional RFC 6238 TOTP Step-Up 2FA validation.
    /// </summary>
    Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default);

    Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default);

    /// <summary>
    /// Rejects a ticket with full approver context (tenant binding).
    /// </summary>
    Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default);

    Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default);

    IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null);

    Task<HitLApprovalTicket> CreateChallengeAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
        => throw new NotSupportedException("Challenge issuance requires a step-up approval service that supports non-blocking challenges.");

    Task<HitLApprovalTicket?> FindApprovedTicketAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
        => Task.FromResult<HitLApprovalTicket?>(null);

    Task<HitLApprovalTicket?> FindPendingTicketAsync(
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
        => Task.FromResult<HitLApprovalTicket?>(null);

    Task<bool> TryConsumeApprovedTicketAsync(
        string approvalId,
        string toolName,
        string tenantId,
        string requesterSid,
        TableIdentifier targetTable,
        string? justification = null,
        CancellationToken ct = default)
        => Task.FromResult(false);
}

/// <summary>
/// SEC C-05: Identity of an approver for HitL Four-Eyes decisions.
/// </summary>
/// <param name="ApproverSid">Primary approver identity (same derivation as the requester: <c>GetUserSid()</c>).</param>
/// <param name="Identifiers">All user-bound identifiers of the approver (oid, sub, upn, NameIdentifier, PrimarySid ...).
/// If any of them equals the requester identity the approval is treated as self-approval.</param>
/// <param name="TenantId">Tenant of the approver. Tickets of other tenants are invisible unless <paramref name="IsCrossTenantAdmin"/> is set.</param>
/// <param name="IsCrossTenantAdmin">True for cluster-wide administrators that may act across tenants.</param>
public sealed record HitLApproverContext(
    string ApproverSid,
    IReadOnlyCollection<string> Identifiers,
    string? TenantId,
    bool IsCrossTenantAdmin = false);
