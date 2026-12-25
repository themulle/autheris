namespace Autheris.Application.Governance.Metadata;

using System;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public enum MetadataDecisionStatus
{
    Decided,

    /// <summary>The caller may not decide proposals, or no user identity could be established.</summary>
    Forbidden,

    NotFound,
    AlreadyDecided,
    Expired,

    /// <summary>The caller is the submitter (in any identifier form). Nobody decides their own proposal.</summary>
    SelfDecision,

    /// <summary>The governed state changed since the proposal was computed, or no current state hash was given for an approval.</summary>
    StateChanged,

    /// <summary>The reason is not acceptable text.</summary>
    InvalidReason
}

/// <summary>The outcome of a decision. <paramref name="Proposal"/> is the stored proposal after a successful decision.</summary>
public sealed record MetadataDecisionResult(MetadataDecisionStatus Status, MetadataProposal? Proposal = null);

/// <summary>Decides metadata proposals. A host-only port: modules cannot register or replace it.</summary>
public interface IMetadataProposalDecisionService
{
    /// <summary>
    /// Approves or rejects a pending proposal. <paramref name="currentStateHash"/> is the hash of the governed state as it is now (see
    /// <see cref="MetadataStateHash"/>); an approval needs it and only succeeds when it equals the hash the proposal was computed against.
    /// </summary>
    Task<MetadataDecisionResult> DecideAsync(
        ClaimsPrincipal decider,
        string proposalId,
        bool approve,
        string? currentStateHash,
        string? reason,
        SecurityPrincipalContext? callerContext = null,
        CancellationToken ct = default);
}

/// <summary>
/// The rules of a proposal decision: only GovernanceAdmin decides, never the submitter, only a pending proposal that has not expired, an approval
/// only against the state hash the proposal was computed against, and the first decision wins. The decision is on the required audit chain before
/// success is reported; when the audit entry cannot be written the decision is taken back.
/// </summary>
public sealed class MetadataProposalDecisionService(
    IMetadataProposalStore store,
    IAuditWriter auditWriter,
    TimeProvider? timeProvider = null) : IMetadataProposalDecisionService
{
    public const int MaxReasonLength = 512;

    private readonly IMetadataProposalStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly IAuditWriter _audit = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<MetadataDecisionResult> DecideAsync(
        ClaimsPrincipal decider,
        string proposalId,
        bool approve,
        string? currentStateHash,
        string? reason,
        SecurityPrincipalContext? callerContext = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(decider);
        ArgumentException.ThrowIfNullOrWhiteSpace(proposalId);

        if (decider.Identity?.IsAuthenticated != true || !ControlPlanePrivileges.HoldsGovernanceAdminRole(decider) || decider.GetUserSid() is not { } deciderSid)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.Forbidden);
        }

        var normalizedReason = UntrustedText.Normalize(reason, MaxReasonLength, allowLineFeed: false);
        if (!normalizedReason.IsValid)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.InvalidReason);
        }

        if (approve && string.IsNullOrWhiteSpace(currentStateHash))
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.StateChanged);
        }

        var proposal = await _store.FindAsync(proposalId, ct).ConfigureAwait(false);
        if (proposal is null)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.NotFound);
        }

        // The submitter never decides, in any identifier form. The store enforces the same rule for the stored submitter value.
        var identifiers = ActorIdentifiers.Collect(decider, deciderSid, callerContext);
        if (ActorIdentifiers.IsActorSubject(identifiers, proposal.SubmittedBy))
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.SelfDecision);
        }

        var now = _time.GetUtcNow().ToUniversalTime();
        var status = approve ? MetadataProposalStatus.Approved : MetadataProposalStatus.Rejected;
        var outcome = await _store.TryRecordDecisionAsync(
            proposalId, status, deciderSid.Value, now, normalizedReason.Value, approve ? currentStateHash : null, ct).ConfigureAwait(false);
        if (outcome != MetadataTransitionOutcome.Decided)
        {
            return new MetadataDecisionResult(Map(outcome));
        }

        try
        {
            await _audit.RecordRequiredAsync(Entry(proposal, status, deciderSid, now, normalizedReason.Value is not null), ct).ConfigureAwait(false);
        }
        catch
        {
            // The decision is not reported without its audit entry: it goes back to pending (best effort, never hiding the original failure).
            await _store.TryRevertAsync(proposalId, status, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        return new MetadataDecisionResult(
            MetadataDecisionStatus.Decided,
            proposal with { Status = status, DecidedBy = deciderSid.Value, DecidedAt = now, Reason = normalizedReason.Value });
    }

    private static MetadataDecisionStatus Map(MetadataTransitionOutcome outcome) => outcome switch
    {
        MetadataTransitionOutcome.NotFound => MetadataDecisionStatus.NotFound,
        MetadataTransitionOutcome.AlreadyDecided => MetadataDecisionStatus.AlreadyDecided,
        MetadataTransitionOutcome.Expired => MetadataDecisionStatus.Expired,
        MetadataTransitionOutcome.SelfDecision => MetadataDecisionStatus.SelfDecision,
        MetadataTransitionOutcome.StateChanged => MetadataDecisionStatus.StateChanged,
        _ => MetadataDecisionStatus.Forbidden
    };

    // Codes and flags only: no current or proposed value, no reason text, no file content.
    private static AuditLogEntry Entry(MetadataProposal proposal, MetadataProposalStatus status, Sid actor, DateTimeOffset now, bool reasonGiven) => new()
    {
        Id = Guid.NewGuid(),
        OccurredAt = now,
        EventType = AuditEventTypes.MetadataProposalDecided,
        ActorSid = actor,
        TargetTable = string.Empty,
        Decision = status == MetadataProposalStatus.Approved ? "APPROVED" : "REJECTED",
        DetailsJson = JsonSerializer.Serialize(new
        {
            ProposalId = proposal.Id,
            proposal.ChangeKind,
            proposal.RunId,
            SubmittedBy = proposal.SubmittedBy,
            ReasonGiven = reasonGiven
        })
    };
}
