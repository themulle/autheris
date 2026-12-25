namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Security;

public enum MetadataBulkStatus
{
    /// <summary>The preview was computed. Nothing was written.</summary>
    Previewed,

    /// <summary>The run went through the whole set. <see cref="MetadataBulkResult.ConflictCounts"/> tells what stayed pending.</summary>
    Decided,

    Forbidden,
    InvalidReason,

    /// <summary>The set differs from the previewed one. Nothing was written.</summary>
    SelectionChanged,

    /// <summary>The filter matches more than <see cref="MetadataProposalLimits.MaxSelection"/> proposals.</summary>
    TooMany,

    /// <summary>The run stopped on a failure. The parts reported as decided are stored with their writes; the rest is pending.</summary>
    Interrupted
}

/// <summary>A bulk decision or its preview.</summary>
/// <param name="Selected">The proposals the decision covers.</param>
/// <param name="SelectionHash">Binds a decision to the set: the ids, kinds, tables and the current and proposed values.</param>
/// <param name="OwnProposals">Matching proposals the caller submitted itself; they are left out.</param>
public sealed record MetadataBulkResult(
    MetadataBulkStatus Status,
    int Selected = 0,
    string? SelectionHash = null,
    int OwnProposals = 0)
{
    /// <summary>Most conflicts one answer lists; <see cref="ConflictCounts"/> counts all of them.</summary>
    public const int MaxListedConflicts = 100;

    /// <summary>Selected proposals per kind.</summary>
    public IReadOnlyDictionary<string, int> Kinds { get; init; } = new Dictionary<string, int>();

    /// <summary>Matching proposals per kind that a bulk approval leaves out, because each is approved on its own.</summary>
    public IReadOnlyDictionary<string, int> NeedSingleApproval { get; init; } = new Dictionary<string, int>();

    public string? BulkId { get; init; }

    public int Decided { get; init; }

    public IReadOnlyDictionary<MetadataDecisionStatus, int> ConflictCounts { get; init; } = new Dictionary<MetadataDecisionStatus, int>();

    /// <summary>The first conflicts. The others are the proposals that are still pending.</summary>
    public IReadOnlyList<MetadataProposalConflict> Conflicts { get; init; } = [];

    /// <summary>What stopped an interrupted run, for the log of the host. Never part of an answer.</summary>
    public Exception? Failure { get; init; }
}

public sealed partial class MetadataProposalDecisionService
{
    public async Task<MetadataBulkResult> PreviewAsync(
        ClaimsPrincipal decider, MetadataProposalFilter filter, bool approve, SecurityPrincipalContext? callerContext = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(filter);
        return Authorize(decider) is { } sid
            ? (await SelectAsync(ActorIdentifiers.Collect(decider, sid, callerContext), filter, approve, ct).ConfigureAwait(false)).Result
            : new MetadataBulkResult(MetadataBulkStatus.Forbidden);
    }

    public async Task<MetadataBulkResult> DecideManyAsync(
        ClaimsPrincipal decider,
        MetadataProposalFilter filter,
        bool approve,
        string selectionHash,
        string? reason,
        SecurityPrincipalContext? callerContext = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(selectionHash);
        if (Authorize(decider) is not { } sid)
        {
            return new MetadataBulkResult(MetadataBulkStatus.Forbidden);
        }

        if (!TryReason(reason, approve, out var text))
        {
            return new MetadataBulkResult(MetadataBulkStatus.InvalidReason);
        }

        var (preview, texts, others, superseded) = await SelectAsync(ActorIdentifiers.Collect(decider, sid, callerContext), filter, approve, ct).ConfigureAwait(false);
        if (preview.Status != MetadataBulkStatus.Previewed)
        {
            return preview;
        }

        if (!string.Equals(preview.SelectionHash, selectionHash, StringComparison.Ordinal))
        {
            return new MetadataBulkResult(MetadataBulkStatus.SelectionChanged);
        }

        var decision = new MetadataDecision(sid, _time.GetUtcNow().ToUniversalTime(), text, Guid.NewGuid().ToString("D"));
        var context = new MetadataDecider(decider, callerContext ?? SecurityPrincipalContext.FromPrincipal(decider), decision.DecidedAt);
        var run = new BulkRun();
        var status = MetadataBulkStatus.Decided;
        Exception? failure = null;

        // One catalog version for the additive writes of the run instead of one per part.
        await using (_writeScopes.Begin("metadata-proposals").ConfigureAwait(false))
        {
            try
            {
                foreach (var part in texts.Chunk(MetadataProposalLimits.ChunkSize))
                {
                    var proposals = await _store.FindManyAsync(part, ct).ConfigureAwait(false);
                    if (!approve)
                    {
                        run.Add(proposals.Count, await RejectAsync(proposals, decision, ct).ConfigureAwait(false));
                        continue;
                    }

                    // A catalog write takes a limited number of tables, which a part with one proposal per table can exceed.
                    foreach (var tables in proposals.GroupBy(p => p.TableKey, StringComparer.Ordinal).Chunk(_setWriter.MaxTablesPerSet))
                    {
                        MetadataProposal[] set = [.. tables.SelectMany(t => t)];
                        run.Add(set.Length, await _setWriter.ApproveTextsAsync(set, decision, ct).ConfigureAwait(false));
                    }
                }

                // An older proposal can expect exactly the text the later one has just written, so it is never compared with the catalog.
                run.Add(superseded.Count, [.. superseded.Select(id => new MetadataProposalConflict(id, MetadataDecisionStatus.StateChanged))]);
                foreach (var part in others.Chunk(MetadataProposalLimits.ChunkSize))
                {
                    foreach (var proposal in await _store.FindManyAsync(part, ct).ConfigureAwait(false))
                    {
                        var outcome = await DecideHeldAsync(proposal, approve, decision, context, ct).ConfigureAwait(false);
                        run.Add(1, outcome == MetadataDecisionStatus.Decided ? [] : [new MetadataProposalConflict(proposal.Id, outcome)]);
                    }
                }
            }
#pragma warning disable CA1031 // The parts before the failure are stored, so the caller must learn how far the run came.
            catch (Exception ex)
            {
                (status, failure) = (MetadataBulkStatus.Interrupted, ex);
            }
#pragma warning restore CA1031
        }

        return preview with
        {
            Status = status,
            BulkId = decision.BulkId,
            Decided = run.Decided,
            ConflictCounts = run.Counts,
            Conflicts = run.Conflicts,
            Failure = failure
        };
    }

    /// <summary>Rejects the proposals whose value is not in force; the others stay pending and are reported.</summary>
    private async Task<IReadOnlyList<MetadataProposalConflict>> RejectAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct)
    {
        var inForce = await _applier.FindInForceAsync(proposals, ct).ConfigureAwait(false);
        var conflicts = await _setWriter.RejectAsync([.. proposals.Where(p => !inForce.Contains(p.Id))], decision, ct).ConfigureAwait(false);
        return [.. conflicts, .. inForce.Select(id => new MetadataProposalConflict(id, MetadataDecisionStatus.AlreadyInForce))];
    }

    /// <summary>
    /// Reads the matching pending proposals and hashes them. <c>Texts</c> are decided as sets, <c>Others</c> (approved relationships) one by one. Only ids
    /// are kept. <c>Superseded</c> are the proposals of texts for which an approval takes a later one; they are not written.
    /// </summary>
    private async Task<(MetadataBulkResult Result, List<string> Texts, List<string> Others, List<string> Superseded)> SelectAsync(HashSet<string> identifiers, MetadataProposalFilter filter, bool approve, CancellationToken ct)
    {
        List<string> texts = [], others = [], superseded = [];
        var latest = new Dictionary<(string? Column, string Kind), (string Id, DateTimeOffset SubmittedAt)>();
        var (table, selected) = ((string?)null, 0);
        var kinds = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var single = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var submitters = new Dictionary<string, bool>(StringComparer.Ordinal);
        var own = 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(approve ? "approve\n"u8 : "reject\n"u8);
        await foreach (var p in _store.StreamAsync(Query(filter with { Status = MetadataProposalStatus.Pending }), ct).ConfigureAwait(false))
        {
            if (!submitters.TryGetValue(p.SubmittedBy, out var isOwn))
            {
                submitters[p.SubmittedBy] = isOwn = ActorIdentifiers.IsActorSubject(identifiers, p.SubmittedBy);
            }

            if (isOwn)
            {
                own++;
                continue;
            }

            if (approve && !MetadataProposalKinds.AllowsBulkApproval(p.ChangeKind))
            {
                single[p.ChangeKind] = single.GetValueOrDefault(p.ChangeKind) + 1;
                continue;
            }

            if (selected++ == MetadataProposalLimits.MaxSelection)
            {
                return (new MetadataBulkResult(MetadataBulkStatus.TooMany), [], [], []);
            }

            kinds[p.ChangeKind] = kinds.GetValueOrDefault(p.ChangeKind) + 1;
            if (!approve)
            {
                texts.Add(p.Id);
            }
            else if (p.ChangeKind == MetadataProposalKinds.TableRelation)
            {
                others.Add(p.Id);
            }
            else
            {
                AddText(p);
            }

            hash.AppendData(Encoding.ASCII.GetBytes(MetadataStateHash.Compute(p.Id, p.TableKey, p.ColumnName, p.ChangeKind, p.CurrentValue, p.ProposedValue)));
        }

        texts.AddRange(latest.Values.Select(l => l.Id));
        return (new MetadataBulkResult(MetadataBulkStatus.Previewed, selected, Convert.ToHexStringLower(hash.GetHashAndReset()), own) { Kinds = kinds, NeedSingleApproval = single }, texts, others, superseded);

        // The proposals arrive table by table.
        void AddText(MetadataProposal p)
        {
            if (table != p.TableKey)
            {
                texts.AddRange(latest.Values.Select(l => l.Id));
                latest.Clear();
                table = p.TableKey;
            }

            var text = (p.ColumnName?.ToUpperInvariant(), p.ChangeKind);
            if (!latest.TryGetValue(text, out var other))
            {
                latest[text] = (p.Id, p.SubmittedAt);
            }
            else if (p.SubmittedAt > other.SubmittedAt)
            {
                superseded.Add(other.Id);
                latest[text] = (p.Id, p.SubmittedAt);
            }
            else
            {
                superseded.Add(p.Id);
            }
        }
    }

    /// <summary>Counts the outcome of a run and keeps the first conflicts.</summary>
    private sealed class BulkRun
    {
        public int Decided { get; private set; }

        public Dictionary<MetadataDecisionStatus, int> Counts { get; } = [];

        public List<MetadataProposalConflict> Conflicts { get; } = [];

        public void Add(int proposals, IReadOnlyList<MetadataProposalConflict> conflicts)
        {
            Decided += proposals - conflicts.Count;
            foreach (var conflict in conflicts)
            {
                Counts[conflict.Status] = Counts.GetValueOrDefault(conflict.Status) + 1;
                if (Conflicts.Count < MetadataBulkResult.MaxListedConflicts)
                {
                    Conflicts.Add(conflict);
                }
            }
        }
    }
}
