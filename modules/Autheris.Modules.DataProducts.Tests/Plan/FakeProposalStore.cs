namespace Autheris.Modules.DataProducts.Tests.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Metadata;

/// <summary>Records the runs and proposals an import stores.</summary>
internal sealed class FakeProposalStore : IMetadataProposalStore
{
    public List<MetadataImportRun> Runs { get; } = [];

    public List<MetadataProposal> Added { get; } = [];

    public Task RecordRunAsync(MetadataImportRun run, CancellationToken ct = default)
    {
        Runs.Add(run);
        return Task.CompletedTask;
    }

    public Task<bool> MarkRunAppliedAsync(string runId, DateTimeOffset appliedAt, string? countsJson, CancellationToken ct = default)
    {
        var i = Runs.FindIndex(r => r.Id == runId);
        Runs[i] = Runs[i] with { AppliedAt = appliedAt, CountsJson = countsJson };
        return Task.FromResult(true);
    }

    public Task AddAsync(MetadataProposal proposal, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<int> AddMissingAsync(IReadOnlyList<MetadataProposal> proposals, CancellationToken ct = default)
    {
        var missing = proposals.Where(p => !Added.Any(a => a.StateHash == p.StateHash && a.ProposedValue == p.ProposedValue && a.Justification == p.Justification)).ToList();
        Added.AddRange(missing);
        return Task.FromResult(missing.Count);
    }

    public Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default) => Task.FromResult(Added.FirstOrDefault(p => p.Id == id));

    public Task<IReadOnlyList<MetadataProposal>> ListPendingAsync(DateTimeOffset now, int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<MetadataProposal>>(Added);

    public Task<MetadataTransitionOutcome> TryRecordDecisionAsync(string id, MetadataProposalStatus status, string decidedBy, DateTimeOffset decidedAt, string? reason, string? expectedStateHash, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public Task<bool> TryRevertAsync(string id, MetadataProposalStatus from, CancellationToken ct = default) => throw new NotSupportedException();

    public Task<int> ExpireDueAsync(DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
}
