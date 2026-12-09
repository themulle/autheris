namespace Autheris.Domain.Model;

using System;
using Autheris.Domain.Common;

public enum HitLApprovalStatus
{
    Pending = 1,
    Approved = 2,
    Rejected = 3,
    Expired = 4
}

public sealed record HitLApprovalTicket(
    string ApprovalId,
    string ToolName,
    string TenantId,
    string RequesterSid,
    TableIdentifier TargetTable,
    string? Justification,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    HitLApprovalStatus Status,
    string? ApproverSid = null,
    string? RejectionReason = null,
    string? ItsmTicketId = null,
    string? ItsmTicketUrl = null,
    string? Signature = null
);

/// <summary>What a reject or approve decision did to the ticket; set by the service on the reject paths.</summary>
public enum HitLDecisionOutcome
{
    Applied = 1,
    NotFound = 2,
    AlreadyDecided = 3,
    Contended = 4
}

public sealed record HitLApprovalResult(
    bool IsApproved,
    HitLApprovalTicket Ticket,
    string? Message = null,
    HitLDecisionOutcome? Outcome = null
);

public sealed record HitLApprovalBroadcast(
    string ApprovalId,
    string ApproverSid,
    bool IsApproved,
    string? Reason,
    DateTimeOffset IssuedAt,
    string? Signature = null
);
