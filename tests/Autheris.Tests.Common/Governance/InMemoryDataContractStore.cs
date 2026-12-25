using Autheris.Application.Governance.Contracts;

namespace Autheris.Tests.Common.Governance;

/// <summary>
/// Atomic in-memory <see cref="IDataContractStore"/> with the semantics of the SQL stores (generation, replacement by table key, kept results
/// of unchanged assertions, idempotent and ordered results). One instance shared by several engines models replicas; <see cref="FailReads"/>
/// models an unreadable contract state.
/// </summary>
public sealed class InMemoryDataContractStore : IDataContractStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, StoredContract> _byId = new(StringComparer.Ordinal);
    private readonly List<ContractEvaluation> _evaluations = [];
    private long _generation = 1;

    private volatile bool _failReads;

    /// <summary>When true every read throws, like an unreachable governance database.</summary>
    public bool FailReads
    {
        get => _failReads;
        set => _failReads = value;
    }

    public int GenerationReads { get; private set; }

    public int FullLoads { get; private set; }

    public Task<long> GetGenerationAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfFailing();
            GenerationReads++;
            return Task.FromResult(_generation);
        }
    }

    public Task<ContractStoreSnapshot> LoadAllAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfFailing();
            FullLoads++;
            return Task.FromResult(new ContractStoreSnapshot(_generation, [.. _byId.Values.OrderBy(c => c.TableKey, StringComparer.Ordinal)]));
        }
    }

    public Task<StoredContract?> FindByIdAsync(string id, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfFailing();
            return Task.FromResult(_byId.GetValueOrDefault(id));
        }
    }

    public Task<StoredContract?> FindByTableKeyAsync(string tableKey, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfFailing();
            return Task.FromResult(_byId.Values.FirstOrDefault(c => c.TableKey == tableKey));
        }
    }

    /// <summary>Stores a contract synchronously (test arrangement); same rules as <see cref="UpsertAsync"/>.</summary>
    public void Seed(StoredContract contract) => UpsertAsync(contract, null).Wait();

    public Task<ContractWriteResult> UpsertAsync(StoredContract contract, long? expectedRowVersion, CancellationToken ct = default)
    {
        DataContractKeys.Validate(contract);
        lock (_gate)
        {
            var other = _byId.Values.FirstOrDefault(c => c.TableKey == contract.TableKey && c.Id != contract.Id);
            _byId.TryGetValue(contract.Id, out var existing);
            if (existing is not null && expectedRowVersion is { } expected && expected != existing.RowVersion)
            {
                return Task.FromResult(new ContractWriteResult(ContractWriteStatus.Conflict, 0, existing.RowVersion));
            }

            if (existing is null && expectedRowVersion is > 0)
            {
                return Task.FromResult(new ContractWriteResult(ContractWriteStatus.Conflict, 0, 0));
            }

            if (other is not null && expectedRowVersion is not null)
            {
                return Task.FromResult(new ContractWriteResult(ContractWriteStatus.Conflict, 0, 0));
            }

            if (other is not null)
            {
                _byId.Remove(other.Id);
                _evaluations.RemoveAll(e => e.ContractId == other.Id);
            }

            var stored = existing?.Assertions.ToDictionary(a => a.AssertionId, StringComparer.OrdinalIgnoreCase) ?? [];
            var merged = contract.Assertions.Select(a =>
            {
                if (!stored.TryGetValue(a.AssertionId, out var old))
                {
                    return a;
                }

                a = a with { AssertionId = old.AssertionId };
                if (!a.SameDefinition(old) || (a.State != AssertionState.Unknown && !(old.EvaluatedAt > a.EvaluatedAt)))
                {
                    return a;
                }

                return a with { State = old.State, ReasonCode = old.ReasonCode, EvaluatedAt = old.EvaluatedAt, ExpiresAt = old.ExpiresAt };
            }).ToList();
            var version = (existing?.RowVersion ?? 0) + 1;
            _byId[contract.Id] = contract with { Assertions = merged, RowVersion = version, CreatedAt = existing?.CreatedAt ?? contract.CreatedAt };
            _generation++;
            return Task.FromResult(new ContractWriteResult(existing is null ? ContractWriteStatus.Created : ContractWriteStatus.Updated, _generation, version));
        }
    }

    public Task<ContractResultOutcome> RecordResultAsync(ContractAssertionResult result, CancellationToken ct = default)
    {
        DataContractKeys.Validate(result);
        lock (_gate)
        {
            var known = _byId.TryGetValue(result.ContractId, out var contract) ? contract.Assertions.FirstOrDefault(a => a.AssertionId.Equals(result.AssertionId, StringComparison.OrdinalIgnoreCase)) : null;
            if (contract is null || known is null)
            {
                return Task.FromResult(new ContractResultOutcome(ContractResultStatus.NotFound, _generation));
            }

            result = result with { AssertionId = known.AssertionId };

            if (_evaluations.Any(e => e.ContractId == result.ContractId && e.AssertionId == result.AssertionId && e.Source == result.Source && e.RunId == result.RunId))
            {
                return Task.FromResult(new ContractResultOutcome(ContractResultStatus.Duplicate, _generation));
            }

            _evaluations.Add(new ContractEvaluation(
                Guid.NewGuid().ToString("D"), result.ContractId, result.AssertionId, result.Passed, result.ReasonCode, result.Source, result.RunId, result.ReportedBy, result.EvaluatedAt));
            var assertion = contract.Assertions.Single(a => a.AssertionId == result.AssertionId);
            if (assertion.EvaluatedAt is { } stored && stored > result.EvaluatedAt)
            {
                return Task.FromResult(new ContractResultOutcome(ContractResultStatus.HistoryOnly, _generation));
            }

            var updated = assertion with
            {
                State = result.Passed ? AssertionState.Pass : AssertionState.Fail,
                ReasonCode = result.ReasonCode,
                EvaluatedAt = result.EvaluatedAt,
                ExpiresAt = result.ExpiresAt
            };
            _byId[contract.Id] = contract with { Assertions = [.. contract.Assertions.Select(a => a.AssertionId == result.AssertionId ? updated : a)] };
            _generation++;
            return Task.FromResult(new ContractResultOutcome(ContractResultStatus.Applied, _generation));
        }
    }

    public Task<IReadOnlyList<ContractEvaluation>> ListEvaluationsAsync(string contractId, string? assertionId, int limit, CancellationToken ct = default)
    {
        lock (_gate)
        {
            ThrowIfFailing();
            return Task.FromResult<IReadOnlyList<ContractEvaluation>>([.. _evaluations
                .Where(e => e.ContractId == contractId && (assertionId is null || e.AssertionId.Equals(assertionId, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(e => e.EvaluatedAt)
                .Take(limit)]);
        }
    }

    public Task<int> PurgeEvaluationsAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_evaluations.RemoveAll(e => e.EvaluatedAt < olderThan));
        }
    }

    private void ThrowIfFailing()
    {
        if (FailReads)
        {
            throw new InvalidOperationException("The governance database is unreachable.");
        }
    }
}
