using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

namespace Autheris.Application.Security;

public sealed record HitLStepUpTableTarget(
    TableIdentifier Table,
    TableAccessDecision? Decision = null,
    TableMetadata? Metadata = null);

public sealed record HitLStepUpRequest(
    string Surface,
    ClaimsPrincipal? Principal,
    string? TenantId,
    string? RequesterSid,
    IReadOnlyList<HitLStepUpTableTarget> Tables,
    string? SuppliedTicketId = null,
    string? CanonicalPayload = null,
    bool RequireRestrictedScope = true,
    bool ThrowOnDeny = true);

public sealed record HitLStepUpOutcome(
    bool Allowed,
    bool IsChallenge,
    string? TicketId,
    TableIdentifier? BlockedTable)
{
    public static HitLStepUpOutcome Allow { get; } = new(Allowed: true, IsChallenge: false, TicketId: null, BlockedTable: null);
}

/// <summary>
/// Unified Human-in-the-Loop step-up enforcement engine shared by MCP and all HTTP read paths (#1458).
/// Always runs strictly AFTER ABAC/tenant authorization so unpermitted callers never receive step-up existence oracles.
/// </summary>
public interface IHitLStepUpEnforcer
{
    ValueTask<bool> IsTableStepUpRestrictedAsync(
        TableIdentifier table,
        TableAccessDecision? decision,
        TableMetadata? metadata,
        string? tenantId,
        CancellationToken ct = default);

    ValueTask<HitLStepUpOutcome> EnforceAsync(
        HitLStepUpRequest request,
        CancellationToken ct = default);
}
