namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public enum MetadataDecisionStatus
{
    Decided,

    /// <summary>The caller may not decide proposals or not make this change directly, or no user identity could be established.</summary>
    Forbidden,

    NotFound,
    AlreadyDecided,
    Expired,

    /// <summary>The caller is the submitter (in any identifier form). Nobody decides their own proposal.</summary>
    SelfDecision,

    /// <summary>The catalog holds neither the value the proposal was based on nor the proposed one. Nothing was written.</summary>
    StateChanged,

    /// <summary>The reason is missing for a rejection, or is not acceptable text.</summary>
    InvalidReason,

    /// <summary>The table, column or contract the proposal names is not available any more.</summary>
    TargetNotAvailable,

    /// <summary>The proposed value cannot be written, for example because a rule of the direct edit refuses it.</summary>
    NotApplicable,

    /// <summary>Another decision of the same proposal is running.</summary>
    Busy,

    /// <summary>The catalog already holds the proposed value, so the proposal cannot be rejected.</summary>
    AlreadyInForce
}

/// <summary>The outcome of a decision. <paramref name="Proposal"/> is the proposal after a successful decision.</summary>
public sealed record MetadataDecisionResult(MetadataDecisionStatus Status, MetadataProposal? Proposal = null);

/// <summary>
/// Lists and decides metadata proposals and writes the approved ones to the catalog. A host-only port: modules cannot register or replace it.
/// </summary>
public interface IMetadataProposalDecisionService
{
    /// <summary>
    /// One page of the proposals the caller manages: all of them for a governance administrator, those of the tables it owns for an owner. A table the
    /// caller does not manage gives the same empty page as a table that does not exist.
    /// </summary>
    Task<MetadataProposalPage> ListAsync(
        ClaimsPrincipal caller, MetadataProposalFilter filter, MetadataProposalPosition? after, int limit, CancellationToken ct = default);

    /// <summary>Approves or rejects one pending proposal. An approval is stored together with its catalog write or not at all.</summary>
    Task<MetadataDecisionResult> DecideAsync(
        ClaimsPrincipal decider, string proposalId, bool approve, string? reason, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default);

    /// <summary>What a bulk decision with this filter would decide, and the hash that binds the decision to exactly that set.</summary>
    Task<MetadataBulkResult> PreviewAsync(
        ClaimsPrincipal decider, MetadataProposalFilter filter, bool approve, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default);

    /// <summary>Decides the set of <see cref="PreviewAsync"/>. A set with another hash is refused before anything is written.</summary>
    Task<MetadataBulkResult> DecideManyAsync(
        ClaimsPrincipal decider,
        MetadataProposalFilter filter,
        bool approve,
        string selectionHash,
        string? reason,
        SecurityPrincipalContext? callerContext = null,
        CancellationToken ct = default);
}

/// <summary>The filter of a list or bulk decision as the caller states it. A bulk decision always means pending proposals.</summary>
public sealed record MetadataProposalFilter(
    string? Table = null, string? SourceDocument = null, string? RunId = null, string? ChangeKind = null, MetadataProposalStatus Status = MetadataProposalStatus.Pending)
{
    /// <summary>List only: approved texts for which a source has brought a different text since.</summary>
    public bool SourceDiffers { get; init; }
}

/// <summary>A listed proposal with the import run it came from and, for an approved text, what became of it.</summary>
public sealed record MetadataProposalEntry(MetadataProposal Proposal)
{
    public MetadataImportRun? Run { get; init; }

    public MetadataTextState? Text { get; init; }
}

/// <param name="Items">The proposals of the page.</param>
/// <param name="Next">The position to continue after, or null at the end. A page can hold fewer items than asked for before the end.</param>
public sealed record MetadataProposalPage(IReadOnlyList<MetadataProposalEntry> Items, MetadataProposalPosition? Next)
{
    public static MetadataProposalPage Empty { get; } = new([], null);
}

/// <summary>
/// The rules of a proposal decision: only GovernanceAdmin decides, never the submitter, only a pending proposal that has not expired, an approval only
/// while the catalog holds the value the proposal was based on (or already the proposed one), a rejection only while the proposed value is not in force, and
/// the first decision wins. The decision, its audit entry
/// and the write it stands for succeed together: the proposal stays pending when one of them fails.
/// </summary>
public sealed partial class MetadataProposalDecisionService(
    IMetadataProposalStore store,
    IMetadataProposalSetWriter setWriter,
    IMetadataProposalApplier applier,
    IContainerOwnership owners,
    ICatalogWriteScopeFactory writeScopes,
    IAuditWriter auditWriter,
    TimeProvider? timeProvider = null) : IMetadataProposalDecisionService
{
    public const int MaxReasonLength = 512;

    /// <summary>Most tables with proposals an owner's list looks at; a table filter narrows it.</summary>
    internal const int MaxOwnerTables = 20_000;

    private readonly IMetadataProposalStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly IMetadataProposalSetWriter _setWriter = setWriter ?? throw new ArgumentNullException(nameof(setWriter));
    private readonly IMetadataProposalApplier _applier = applier ?? throw new ArgumentNullException(nameof(applier));
    private readonly IContainerOwnership _owners = owners ?? throw new ArgumentNullException(nameof(owners));
    private readonly ICatalogWriteScopeFactory _writeScopes = writeScopes ?? throw new ArgumentNullException(nameof(writeScopes));
    private readonly IAuditWriter _audit = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<MetadataProposalPage> ListAsync(
        ClaimsPrincipal caller, MetadataProposalFilter filter, MetadataProposalPosition? after, int limit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(filter);
        if (caller.Identity?.IsAuthenticated != true || caller.GetUserSid() is not { } sid)
        {
            return MetadataProposalPage.Empty;
        }

        var query = Query(filter);
        var all = ControlPlanePrivileges.HoldsGovernanceAdminRole(caller);
        if (!all)
        {
            // With a table filter the ownership is asked for exactly that name, whether or not the table or a proposal exists.
            var candidates = query.Tables ?? await _store.ListTablesAsync(query, MaxOwnerTables, ct).ConfigureAwait(false);
            var ids = candidates.Select(k => DatasetId.TryParse(k, out var id) ? id : (TableIdentifier?)null).OfType<TableIdentifier>().ToList();
            var owned = await _owners.GetOwnedOrDelegatedTablesAsync(sid, ids, query.Now, ct).ConfigureAwait(false);
            query = query with { Tables = [.. owned.Select(TableKey)] };
        }

        if (query.Tables is { Count: 0 })
        {
            return MetadataProposalPage.Empty;
        }

        var rows = await _store.QueryAsync(query, after, limit + 1, ct).ConfigureAwait(false);
        var page = rows.Take(limit).ToList();
        var next = rows.Count > limit ? new MetadataProposalPosition(page[^1].TableKey, page[^1].Id) : null;
        var visible = all ? page : (await WithoutForeignRelationsAsync(page, sid, query.Now, ct).ConfigureAwait(false)).ConvertAll(WithoutRuleText);
        var states = await _applier.ReadTextStatesAsync(visible, ct).ConfigureAwait(false);
        if (filter.SourceDiffers)
        {
            visible = [.. visible.Where(p => states.GetValueOrDefault(p.Id)?.SourceText is not null)];
        }

        var runIds = visible.Select(p => p.RunId).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
        var runs = runIds.Count == 0 ? [] : (await _store.FindRunsAsync(runIds, ct).ConfigureAwait(false)).ToDictionary(r => r.Id, StringComparer.Ordinal);
        return new MetadataProposalPage([.. visible.Select(p => new MetadataProposalEntry(p) { Run = p.RunId is null ? null : runs.GetValueOrDefault(p.RunId), Text = states.GetValueOrDefault(p.Id) })], next);
    }

    public async Task<MetadataDecisionResult> DecideAsync(
        ClaimsPrincipal decider, string proposalId, bool approve, string? reason, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(proposalId);
        if (Authorize(decider) is not { } sid)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.Forbidden);
        }

        if (!TryReason(reason, approve, out var text))
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.InvalidReason);
        }

        MetadataProposal? proposal;
        try
        {
            proposal = await _store.FindAsync(proposalId, ct).ConfigureAwait(false);
        }
        catch (MetadataProposalBusyException)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.Busy);
        }

        if (proposal is null)
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.NotFound);
        }

        // The submitter never decides, in any identifier form. The store enforces the same rule for the stored submitter value.
        if (ActorIdentifiers.IsActorSubject(ActorIdentifiers.Collect(decider, sid, callerContext), proposal.SubmittedBy))
        {
            return new MetadataDecisionResult(MetadataDecisionStatus.SelfDecision);
        }

        var decision = new MetadataDecision(sid, _time.GetUtcNow().ToUniversalTime(), text);
        if (await StatusAsync(proposal, decision.DecidedAt, ct).ConfigureAwait(false) is { } closed)
        {
            return new MetadataDecisionResult(closed);
        }

        var status = approve && MetadataProposalKinds.TextOf(proposal.ChangeKind) is not null && proposal.ProposedValue is not null
            ? await ApproveTextAsync(proposal, decision, ct).ConfigureAwait(false)
            : await DecideHeldAsync(proposal, approve, decision, new MetadataDecider(decider, callerContext ?? SecurityPrincipalContext.FromPrincipal(decider), decision.DecidedAt), ct).ConfigureAwait(false);
        return status == MetadataDecisionStatus.Decided
            ? new MetadataDecisionResult(status, proposal with
            {
                Status = approve ? MetadataProposalStatus.Approved : MetadataProposalStatus.Rejected,
                DecidedBy = sid.Value,
                DecidedAt = decision.DecidedAt,
                Reason = text
            })
            : new MetadataDecisionResult(status);
    }

    private async Task<MetadataDecisionStatus> ApproveTextAsync(MetadataProposal proposal, MetadataDecision decision, CancellationToken ct)
    {
        var conflicts = await _setWriter.ApproveTextsAsync([proposal], decision, ct).ConfigureAwait(false);
        return conflicts.Count == 0 ? MetadataDecisionStatus.Decided : conflicts[0].Status;
    }

    /// <summary>The decision keeps the proposal locked and uncommitted while the change and the audit entry are written.</summary>
    private async Task<MetadataDecisionStatus> DecideHeldAsync(MetadataProposal proposal, bool approve, MetadataDecision decision, MetadataDecider decider, CancellationToken ct)
    {
        var status = approve ? MetadataProposalStatus.Approved : MetadataProposalStatus.Rejected;
        var applied = MetadataDecisionStatus.Decided;
        var outcome = await _store.TryRecordDecisionAsync(
            proposal.Id,
            status,
            decision.DecidedBy.Value,
            decision.DecidedAt,
            decision.Reason,
            approve ? proposal.StateHash : null,
            async token =>
            {
                applied = approve ? await _applier.ApplyAsync(proposal, decider, token).ConfigureAwait(false)
                    : (await _applier.FindInForceAsync([proposal], token).ConfigureAwait(false)).Count > 0 ? MetadataDecisionStatus.AlreadyInForce
                    : MetadataDecisionStatus.Decided;
                if (applied != MetadataDecisionStatus.Decided)
                {
                    return false;
                }

                await _audit.RecordRequiredAsync(MetadataProposalAudit.PerTable([proposal], status, decision).Single(), token).ConfigureAwait(false);
                return true;
            },
            ct).ConfigureAwait(false);
        return outcome == MetadataTransitionOutcome.Refused ? applied : Map(outcome);
    }

    /// <summary>Null for a proposal that can be decided. An expired one is marked, so it leaves the list of pending proposals.</summary>
    private async Task<MetadataDecisionStatus?> StatusAsync(MetadataProposal proposal, DateTimeOffset now, CancellationToken ct)
    {
        if (proposal.Status == MetadataProposalStatus.Pending && proposal.ExpiresAt <= now)
        {
            await _store.ExpireDueAsync(now, ct).ConfigureAwait(false);
            return MetadataDecisionStatus.Expired;
        }

        return proposal.Status switch
        {
            MetadataProposalStatus.Pending => null,
            MetadataProposalStatus.Expired => MetadataDecisionStatus.Expired,
            _ => MetadataDecisionStatus.AlreadyDecided
        };
    }

    /// <summary>The identity of a caller that may decide, or null.</summary>
    private static Sid? Authorize(ClaimsPrincipal decider)
    {
        ArgumentNullException.ThrowIfNull(decider);
        return decider.Identity?.IsAuthenticated == true && !decider.IsReadOnly() && ControlPlanePrivileges.HoldsGovernanceAdminRole(decider) ? decider.GetUserSid() : null;
    }

    private static bool TryReason(string? reason, bool approve, out string? text)
    {
        var normalized = UntrustedText.Normalize(reason, MaxReasonLength, allowLineFeed: false);
        text = normalized.Value;
        return normalized.IsValid && (approve || !string.IsNullOrWhiteSpace(text));
    }

    private MetadataProposalQuery Query(MetadataProposalFilter filter) => new(
        _time.GetUtcNow().ToUniversalTime(),
        filter.Status,
        filter.SourceDocument,
        filter.RunId,
        filter.ChangeKind)
    {
        Tables = filter.Table is null ? null : DatasetId.TryParse(filter.Table, out var id) ? [TableKey(id)] : []
    };

    private static string TableKey(TableIdentifier table) => Contracts.DataContractKeys.TableKey(table);

    /// <summary>The text of a rule is for governance administrators, as in the export of a contract. An owner sees its severity and a digest.</summary>
    private static MetadataProposal WithoutRuleText(MetadataProposal proposal)
    {
        return proposal.ChangeKind.StartsWith(MetadataProposalKinds.AssertionPrefix, StringComparison.Ordinal)
            ? proposal with { CurrentValue = Summary(proposal.CurrentValue), ProposedValue = Summary(proposal.ProposedValue) }
            : proposal;

        static string? Summary(string? definition) =>
            Contracts.AssertionDefinition.Parse(string.Empty, definition) is { } assertion ? Contracts.AssertionDefinition.Summarize(assertion) : null;
    }

    /// <summary>A relationship names a second table. An owner sees it only when it owns that table as well.</summary>
    private async Task<List<MetadataProposal>> WithoutForeignRelationsAsync(List<MetadataProposal> page, Sid sid, DateTimeOffset now, CancellationToken ct)
    {
        var parents = page.Where(p => p.ChangeKind == MetadataProposalKinds.TableRelation).ToDictionary(p => p.Id, p => MetadataProposalApplier.ParentOf(p), StringComparer.Ordinal);
        if (parents.Count == 0)
        {
            return page;
        }

        var owned = await _owners.GetOwnedOrDelegatedTablesAsync(sid, [.. parents.Values.OfType<TableIdentifier>().Distinct()], now, ct).ConfigureAwait(false);
        return [.. page.Where(p => !parents.TryGetValue(p.Id, out var parent) || (parent is { } table && owned.Contains(table)))];
    }

    private static MetadataDecisionStatus Map(MetadataTransitionOutcome outcome) => outcome switch
    {
        MetadataTransitionOutcome.Decided => MetadataDecisionStatus.Decided,
        MetadataTransitionOutcome.NotFound => MetadataDecisionStatus.NotFound,
        MetadataTransitionOutcome.AlreadyDecided => MetadataDecisionStatus.AlreadyDecided,
        MetadataTransitionOutcome.Expired => MetadataDecisionStatus.Expired,
        MetadataTransitionOutcome.SelfDecision => MetadataDecisionStatus.SelfDecision,
        MetadataTransitionOutcome.StateChanged => MetadataDecisionStatus.StateChanged,
        MetadataTransitionOutcome.Busy => MetadataDecisionStatus.Busy,
        _ => MetadataDecisionStatus.Forbidden
    };
}
