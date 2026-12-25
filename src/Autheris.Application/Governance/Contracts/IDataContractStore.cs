namespace Autheris.Application.Governance.Contracts;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Persistence of data contracts, their assertion results and the evaluation history. Every write that changes what a reader of a table
/// may see increments the generation of the contract state in the same transaction, so a replica detects a change by comparing one number.
/// A host-only port: modules cannot register or replace it.
/// </summary>
public interface IDataContractStore
{
    /// <summary>The current generation of the contract state. Throws when the state cannot be read (callers must not treat that as "no change").</summary>
    Task<long> GetGenerationAsync(CancellationToken ct = default);

    /// <summary>The generation read first, then every contract with its assertions. The generation is never newer than the data.</summary>
    Task<ContractStoreSnapshot> LoadAllAsync(CancellationToken ct = default);

    Task<StoredContract?> FindByIdAsync(string id, CancellationToken ct = default);

    Task<StoredContract?> FindByTableKeyAsync(string tableKey, CancellationToken ct = default);

    /// <summary>
    /// Creates or replaces the contract with the id. An assertion whose definition is unchanged keeps its latest result unless the write carries one that is not older; a
    /// changed or new assertion starts unknown. With an <paramref name="expectedRowVersion"/> (0 for a new contract) the write is a conflict when the stored
    /// version differs or the table already has a contract with another id. Null skips the version check and replaces a contract of the same table.
    /// </summary>
    Task<ContractWriteResult> UpsertAsync(StoredContract contract, long? expectedRowVersion, CancellationToken ct = default);

    /// <summary>
    /// Appends an evaluation to the history (idempotent per contract, assertion, source and run) and, when it is not older than the stored
    /// result, makes it the latest result of the assertion. The id of the assertion is found in any letter case and recorded as it is stored.
    /// </summary>
    Task<ContractResultOutcome> RecordResultAsync(ContractAssertionResult result, CancellationToken ct = default);

    /// <summary>The newest evaluations first; <paramref name="assertionId"/> narrows to one assertion.</summary>
    Task<IReadOnlyList<ContractEvaluation>> ListEvaluationsAsync(string contractId, string? assertionId, int limit, CancellationToken ct = default);

    /// <summary>Deletes history rows evaluated before <paramref name="olderThan"/>. The latest results of the assertions are not history and stay.</summary>
    Task<int> PurgeEvaluationsAsync(DateTimeOffset olderThan, CancellationToken ct = default);
}
