namespace Autheris.Modules.DataProducts.Tests.Results;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;

/// <summary>A small in-memory <see cref="IDataContractStore"/> for the module tests: contracts by id, results idempotent per run, newest result wins.</summary>
internal sealed class FakeContractStore : IDataContractStore
{
    private readonly Dictionary<string, StoredContract> _contracts = new(StringComparer.Ordinal);
    private readonly List<ContractAssertionResult> _applied = [];
    private readonly List<ContractEvaluation> _history = [];

    public IReadOnlyList<ContractAssertionResult> Recorded => _applied;

    public int Purged { get; private set; }

    public FakeContractStore With(StoredContract contract)
    {
        _contracts[contract.Id] = contract;
        return this;
    }

    public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L);

    public Task<ContractStoreSnapshot> LoadAllAsync(CancellationToken ct = default) => Task.FromResult(new ContractStoreSnapshot(1, [.. _contracts.Values]));

    public Task<StoredContract?> FindByIdAsync(string id, CancellationToken ct = default) => Task.FromResult(_contracts.GetValueOrDefault(id));

    public Task<StoredContract?> FindByTableKeyAsync(string tableKey, CancellationToken ct = default) =>
        Task.FromResult(_contracts.Values.FirstOrDefault(c => c.TableKey == tableKey));

    public int Upserts { get; private set; }

    public Task<ContractWriteResult> UpsertAsync(StoredContract contract, long? expectedRowVersion, CancellationToken ct = default)
    {
        var existing = _contracts.Values.FirstOrDefault(c => c.TableKey == contract.TableKey);
        if ((existing?.RowVersion ?? 0) != (expectedRowVersion ?? 0))
        {
            return Task.FromResult(new ContractWriteResult(ContractWriteStatus.Conflict, 1, existing?.RowVersion ?? 0));
        }

        Upserts++;
        var version = (existing?.RowVersion ?? 0) + 1;
        if (existing is not null && existing.Id != contract.Id)
        {
            _contracts.Remove(existing.Id);
        }

        // Like the store: an unchanged rule keeps its result unless the write carries one.
        var stored = existing?.Assertions.ToDictionary(a => a.AssertionId, StringComparer.OrdinalIgnoreCase) ?? [];
        var merged = contract.Assertions.Select(a => a.State == AssertionState.Unknown && stored.TryGetValue(a.AssertionId, out var old) && a.SameDefinition(old) ? old : a).ToList();
        _contracts[contract.Id] = contract with { RowVersion = version, Assertions = merged };
        return Task.FromResult(new ContractWriteResult(existing is null ? ContractWriteStatus.Created : ContractWriteStatus.Updated, 1, version));
    }

    public Task<ContractResultOutcome> RecordResultAsync(ContractAssertionResult result, CancellationToken ct = default)
    {
        if (_history.Any(e => e.ContractId == result.ContractId && e.AssertionId == result.AssertionId && e.Source == result.Source && e.RunId == result.RunId))
        {
            return Task.FromResult(new ContractResultOutcome(ContractResultStatus.Duplicate, 1));
        }

        _history.Add(new ContractEvaluation(Guid.NewGuid().ToString("D"), result.ContractId, result.AssertionId, result.Passed, result.ReasonCode, result.Source, result.RunId, result.ReportedBy, result.EvaluatedAt));
        var newer = _applied.Any(a => a.ContractId == result.ContractId && a.AssertionId == result.AssertionId && a.EvaluatedAt > result.EvaluatedAt);
        if (newer)
        {
            return Task.FromResult(new ContractResultOutcome(ContractResultStatus.HistoryOnly, 1));
        }

        _applied.Add(result);
        return Task.FromResult(new ContractResultOutcome(ContractResultStatus.Applied, 1));
    }

    public Task<IReadOnlyList<ContractEvaluation>> ListEvaluationsAsync(string contractId, string? assertionId, int limit, CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<ContractEvaluation>>([.. _history.Where(e => e.ContractId == contractId && (assertionId is null || e.AssertionId == assertionId)).OrderByDescending(e => e.EvaluatedAt).Take(limit)]);

    public Task<int> PurgeEvaluationsAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        Purged++;
        return Task.FromResult(_history.RemoveAll(e => e.EvaluatedAt < olderThan));
    }
}
