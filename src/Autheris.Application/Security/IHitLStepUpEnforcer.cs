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

/// <summary>One step-up evaluation.</summary>
/// <param name="ConsumeWhenRestrictedScopeHeld">When false and <paramref name="Principal"/> holds a restricted scope, approved tickets are
/// validated but not consumed: a later execution of the same statement, which enforces step-up for exactly those callers, binds and
/// consumes them (an MCP <c>submit_query_job</c> checked before its job runs). Every other caller consumes as usual, so a ticket is
/// never left reusable.</param>
public sealed record HitLStepUpRequest(
    string Surface,
    ClaimsPrincipal? Principal,
    string? TenantId,
    string? RequesterSid,
    IReadOnlyList<HitLStepUpTableTarget> Tables,
    string? SuppliedTicketId = null,
    string? CanonicalPayload = null,
    bool RequireRestrictedScope = HitLStepUpApplicability.HttpRequiresRestrictedScope,
    bool ThrowOnDeny = true,
    bool ConsumeWhenRestrictedScopeHeld = true);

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

/// <summary>
/// Read-only twin of <see cref="IHitLStepUpEnforcer.EnforceAsync"/> for explaining access: whether step-up would be evaluated
/// for a table. It never creates, validates or consumes a ticket and never writes audit.
/// </summary>
public interface IHitLStepUpApplicability
{
    ValueTask<bool> AppliesAsync(
        HitLStepUpTableTarget target,
        ClaimsPrincipal? principal,
        bool requireRestrictedScope,
        string? tenantId,
        CancellationToken ct = default);
}
