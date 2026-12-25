using Autheris.Application.Governance.Metadata;

namespace Autheris.Tests.Common.Governance;

/// <summary>Atomic in-memory <see cref="IMetadataProposalStore"/> with the decision rules of the SQL store (one lock stands for the conditional update).</summary>
public sealed class InMemoryMetadataProposalStore : IMetadataProposalStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, MetadataProposal> _proposals = new(StringComparer.Ordinal);
    private readonly Dictionary<string, MetadataImportRun> _runs = new(StringComparer.Ordinal);

    public IReadOnlyList<MetadataImportRun> Runs
    {
        get
        {
            lock (_gate)
            {
                return [.. _runs.Values];
            }
        }
    }

    public Task RecordRunAsync(MetadataImportRun run, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (!_runs.TryAdd(run.Id, run))
            {
                throw new InvalidOperationException("The run exists.");
            }
        }

        return Task.CompletedTask;
    }

    public Task<bool> MarkRunAppliedAsync(string runId, DateTimeOffset appliedAt, string? countsJson, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (!_runs.TryGetValue(runId, out var run) || run.AppliedAt is not null)
            {
                return Task.FromResult(false);
            }

            _runs[runId] = run with { AppliedAt = appliedAt, CountsJson = countsJson };
            return Task.FromResult(true);
        }
    }

    public Task AddAsync(MetadataProposal proposal, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (proposal.Status != MetadataProposalStatus.Pending || !_proposals.TryAdd(proposal.Id, proposal))
            {
                throw new ArgumentException("A new proposal is pending and unique.");
            }
        }

        return Task.CompletedTask;
    }

    public Task<int> AddMissingAsync(IReadOnlyList<MetadataProposal> proposals, CancellationToken ct = default)
    {
        lock (_gate)
        {
            var added = 0;
            foreach (var p in proposals)
            {
                var pending = _proposals.Values.Where(o => o.Status == MetadataProposalStatus.Pending && o.ExpiresAt > p.SubmittedAt && o.TableKey == p.TableKey).ToList();
                bool Same(MetadataProposal o) => o.StateHash == p.StateHash && o.ProposedValue == p.ProposedValue && o.Justification == p.Justification;
                foreach (var old in pending.Where(o => !Same(o) && o.SubmittedAt <= p.SubmittedAt && o.ChangeKind == p.ChangeKind && p.ChangeKind != "table.relation"
                    && string.Equals(o.ColumnName, p.ColumnName, StringComparison.OrdinalIgnoreCase)))
                {
                    _proposals[old.Id] = old with { Status = MetadataProposalStatus.Expired, ExpiresAt = p.SubmittedAt };
                }

                if (!pending.Any(Same))
                {
                    _proposals.Add(p.Id, p);
                    added++;
                }
            }

            return Task.FromResult(added);
        }
    }

    public Task<MetadataProposal?> FindAsync(string id, CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_proposals.GetValueOrDefault(id));
        }
    }

    public Task<IReadOnlyList<MetadataProposal>> ListPendingAsync(DateTimeOffset now, int limit, CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<MetadataProposal>>([.. _proposals.Values
                .Where(p => p.Status == MetadataProposalStatus.Pending && p.ExpiresAt > now)
                .OrderByDescending(p => p.SubmittedAt)
                .ThenBy(p => p.Id, StringComparer.Ordinal)
                .Take(limit)]);
        }
    }

    public Task<MetadataTransitionOutcome> TryRecordDecisionAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash,
        CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (!_proposals.TryGetValue(id, out var p))
            {
                return Task.FromResult(MetadataTransitionOutcome.NotFound);
            }

            if (p.Status == MetadataProposalStatus.Expired || (p.Status == MetadataProposalStatus.Pending && p.ExpiresAt <= decidedAt))
            {
                return Task.FromResult(MetadataTransitionOutcome.Expired);
            }

            if (p.Status != MetadataProposalStatus.Pending)
            {
                return Task.FromResult(MetadataTransitionOutcome.AlreadyDecided);
            }

            if (string.Equals(p.SubmittedBy, decidedBy, StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(MetadataTransitionOutcome.SelfDecision);
            }

            if (expectedStateHash is not null && !string.Equals(p.StateHash, expectedStateHash, StringComparison.Ordinal))
            {
                return Task.FromResult(MetadataTransitionOutcome.StateChanged);
            }

            _proposals[id] = p with { Status = status, DecidedBy = decidedBy, DecidedAt = decidedAt, Reason = reason };
            return Task.FromResult(MetadataTransitionOutcome.Decided);
        }
    }

    public Task<bool> TryRevertAsync(string id, MetadataProposalStatus from, CancellationToken ct = default)
    {
        lock (_gate)
        {
            if (!_proposals.TryGetValue(id, out var p) || p.Status != from)
            {
                return Task.FromResult(false);
            }

            _proposals[id] = p with { Status = MetadataProposalStatus.Pending, DecidedBy = null, DecidedAt = null, Reason = null };
            return Task.FromResult(true);
        }
    }

    public Task<int> ExpireDueAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        lock (_gate)
        {
            var due = _proposals.Values.Where(p => p.Status == MetadataProposalStatus.Pending && p.ExpiresAt <= now).ToList();
            foreach (var p in due)
            {
                _proposals[p.Id] = p with { Status = MetadataProposalStatus.Expired };
            }

            return Task.FromResult(due.Count);
        }
    }
}
