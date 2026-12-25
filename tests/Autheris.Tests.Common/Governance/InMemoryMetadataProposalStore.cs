using Autheris.Application.Governance.Metadata;

namespace Autheris.Tests.Common.Governance;

/// <summary>Atomic in-memory <see cref="IMetadataProposalStore"/> with the decision rules of the SQL store (one lock stands for the conditional update).</summary>
#pragma warning disable CA1001 // The semaphore never creates a wait handle, so there is nothing to dispose.
public sealed class InMemoryMetadataProposalStore : IMetadataProposalStore
#pragma warning restore CA1001
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _held = new(1, 1);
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

    /// <summary>The contract id per table key, for the source document filter.</summary>
    public Dictionary<string, string> SourceDocuments { get; } = new(StringComparer.Ordinal);

    private List<MetadataProposal> Matching(MetadataProposalQuery query)
    {
        lock (_gate)
        {
            return [.. _proposals.Values
                .Where(p => (p.Status == MetadataProposalStatus.Pending && p.ExpiresAt <= query.Now ? MetadataProposalStatus.Expired : p.Status) == query.Status)
                .Where(p => query.Tables is null || query.Tables.Contains(p.TableKey))
                .Where(p => query.SourceDocument is null || SourceDocuments.GetValueOrDefault(p.TableKey) == query.SourceDocument)
                .Where(p => query.RunId is null || p.RunId == query.RunId)
                .Where(p => query.ChangeKind is null || p.ChangeKind == query.ChangeKind || (query.ChangeKind == "assertion" && p.ChangeKind.StartsWith("assertion.", StringComparison.Ordinal)))
                .OrderBy(p => p.TableKey, StringComparer.Ordinal)
                .ThenBy(p => p.Id, StringComparer.Ordinal)];
        }
    }

    public Task<IReadOnlyList<MetadataProposal>> FindManyAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<MetadataProposal>>([.. ids.Where(_proposals.ContainsKey).Select(i => _proposals[i])]);
        }
    }

    public Task<IReadOnlyList<MetadataProposal>> QueryAsync(MetadataProposalQuery query, MetadataProposalPosition? after, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<MetadataProposal>>([.. Matching(query)
            .Where(p => after is null || string.CompareOrdinal(p.TableKey, after.TableKey) > 0 || (p.TableKey == after.TableKey && string.CompareOrdinal(p.Id, after.Id) > 0))
            .Take(limit)]);

    public Task<IReadOnlyList<string>> ListTablesAsync(MetadataProposalQuery query, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<string>>([.. Matching(query).Select(p => p.TableKey).Distinct().Take(limit)]);

    public async IAsyncEnumerable<MetadataProposal> StreamAsync(MetadataProposalQuery query, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
    {
        foreach (var proposal in Matching(query))
        {
            yield return proposal;
        }

        await Task.CompletedTask;
    }

    public Task<IReadOnlyList<MetadataImportRun>> FindRunsAsync(IReadOnlyCollection<string> ids, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<MetadataImportRun>>([.. Runs.Where(r => ids.Contains(r.Id))]);

    public async Task<MetadataTransitionOutcome> TryRecordDecisionAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash,
        Func<CancellationToken, Task<bool>>? whileHeld = null,
        CancellationToken ct = default)
    {
        // One decision at a time stands for the row lock the store holds while the work of the decision runs.
        await _held.WaitAsync(ct);
        try
        {
            var before = await FindAsync(id, ct);
            var outcome = await RecordAsync(id, status, decidedBy, decidedAt, reason, expectedStateHash);
            if (outcome != MetadataTransitionOutcome.Decided || whileHeld is null)
            {
                return outcome;
            }

            var done = false;
            try
            {
                done = await whileHeld(ct);
                return done ? outcome : MetadataTransitionOutcome.Refused;
            }
            finally
            {
                if (!done)
                {
                    lock (_gate)
                    {
                        _proposals[id] = before!;
                    }
                }
            }
        }
        finally
        {
            _held.Release();
        }
    }

    private Task<MetadataTransitionOutcome> RecordAsync(
        string id,
        MetadataProposalStatus status,
        string decidedBy,
        DateTimeOffset decidedAt,
        string? reason,
        string? expectedStateHash)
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
