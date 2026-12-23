using System;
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

/// <summary>One step-up evaluation. Step-up applies to every caller on every channel; the token scope never exempts a caller.</summary>
/// <param name="ConsumeTickets">When false, approved tickets are validated but not consumed: a later execution of the same statement,
/// which enforces step-up again for the same caller, binds and consumes them (an MCP <c>submit_query_job</c> checked before its job
/// runs). Only such a pre-check may pass false, so a ticket is never left reusable.</param>
/// <param name="CanonicalPayloadFactory">Builds the payload only when a restricted table is actually read (it can be costly or reject a value);
/// used when <paramref name="CanonicalPayload"/> is null.</param>
/// <param name="ReplaceOperationBinding">Binds the request scope to this operation, replacing an earlier binding, before the check: a tool call that
/// shares its scope with other calls (a JSON-RPC batch) covers only its own reads. Every read it performs afterwards uses this binding.</param>
public sealed record HitLStepUpRequest(
    string Surface,
    ClaimsPrincipal? Principal,
    string? RequesterSid,
    IReadOnlyList<HitLStepUpTableTarget> Tables,
    string? SuppliedTicketId = null,
    string? CanonicalPayload = null,
    bool ThrowOnDeny = true,
    bool ConsumeTickets = true,
    Func<string>? CanonicalPayloadFactory = null,
    bool ReplaceOperationBinding = false);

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
/// Always runs strictly AFTER ABAC authorization so unpermitted callers never receive step-up existence oracles.
/// </summary>
public interface IHitLStepUpEnforcer
{
    ValueTask<bool> IsTableStepUpRestrictedAsync(
        TableIdentifier table,
        TableAccessDecision? decision,
        TableMetadata? metadata,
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
        CancellationToken ct = default);
}
