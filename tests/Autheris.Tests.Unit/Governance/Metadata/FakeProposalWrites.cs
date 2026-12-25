namespace Autheris.Tests.Unit.Governance.Metadata;

using Autheris.Application.Governance.Metadata;
using Autheris.Tests.Common.Governance;

/// <summary>Records what the decision service writes. <see cref="Outcome"/> decides each write; a set is decided in the store it is attached to.</summary>
internal sealed class FakeProposalWrites : IMetadataProposalSetWriter, IMetadataProposalApplier
{
    private readonly object _gate = new();

    public InMemoryMetadataProposalStore? Store { get; set; }

    public Func<MetadataProposal, MetadataDecisionStatus> Outcome { get; init; } = _ => MetadataDecisionStatus.Decided;

    public List<string> Applied { get; } = [];

    public List<int> Sets { get; } = [];

    /// <summary>The number of tables of each set.</summary>
    public List<int> SetTables { get; } = [];

    public int MaxTablesPerSet { get; init; } = MetadataProposalLimits.ChunkSize;

    public Task<MetadataDecisionStatus> ApplyAsync(MetadataProposal proposal, MetadataDecider decider, CancellationToken ct = default)
    {
        var outcome = Outcome(proposal);
        if (outcome == MetadataDecisionStatus.Decided)
        {
            lock (_gate)
            {
                Applied.Add(proposal.Id);
            }
        }

        return Task.FromResult(outcome);
    }

    /// <summary>The ids whose proposed value the catalog holds.</summary>
    public HashSet<string> InForce { get; } = [];

    public Dictionary<string, MetadataTextState> TextStates { get; } = [];

    public Task<IReadOnlySet<string>> FindInForceAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlySet<string>>(proposals.Select(p => p.Id).Where(InForce.Contains).ToHashSet());

    public Task<IReadOnlyDictionary<string, MetadataTextState>> ReadTextStatesAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyDictionary<string, MetadataTextState>>(TextStates);

    public Task<IReadOnlyList<MetadataProposalConflict>> ApproveTextsAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default) =>
        DecideAsync(proposals, decision, MetadataProposalStatus.Approved);

    public Task<IReadOnlyList<MetadataProposalConflict>> RejectAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, CancellationToken ct = default) =>
        DecideAsync(proposals, decision, MetadataProposalStatus.Rejected);

    private async Task<IReadOnlyList<MetadataProposalConflict>> DecideAsync(IReadOnlyList<MetadataProposal> proposals, MetadataDecision decision, MetadataProposalStatus status)
    {
        Sets.Add(proposals.Count);
        SetTables.Add(proposals.Select(p => p.TableKey).Distinct().Count());
        var conflicts = new List<MetadataProposalConflict>();
        foreach (var p in proposals)
        {
            var outcome = status == MetadataProposalStatus.Rejected ? MetadataDecisionStatus.Decided : Outcome(p);
            if (outcome == MetadataDecisionStatus.Decided
                && await Store!.TryRecordDecisionAsync(p.Id, status, decision.DecidedBy.Value, decision.DecidedAt, decision.Reason, null) != MetadataTransitionOutcome.Decided)
            {
                outcome = MetadataDecisionStatus.AlreadyDecided;
            }

            if (outcome != MetadataDecisionStatus.Decided)
            {
                conflicts.Add(new MetadataProposalConflict(p.Id, outcome));
            }
            else if (status == MetadataProposalStatus.Approved)
            {
                Applied.Add(p.Id);
            }
        }

        return conflicts;
    }
}
