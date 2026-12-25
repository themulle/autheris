namespace Autheris.Modules.DataProducts.Results;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;

/// <summary>One reported result of one assertion.</summary>
public sealed record ContractResultInput(string ContractId, string AssertionId, bool Passed, string? ReasonCode, DateTimeOffset EvaluatedAt);

/// <summary>A report of one run of a source: the unit of idempotency is the contract, the assertion, the source and the run.</summary>
public sealed record ContractResultBatch(string Source, string RunId, IReadOnlyList<ContractResultInput> Results);

public enum ContractResultItemStatus
{
    /// <summary>The result is now the latest one of the assertion.</summary>
    Applied,

    /// <summary>An equal or newer result is stored; this one is kept as history only.</summary>
    HistoryOnly,

    /// <summary>The same run was reported before.</summary>
    Duplicate,

    /// <summary>No such contract or assertion. The answer is the same for both, so it never tells which ids exist.</summary>
    UnknownTarget,

    /// <summary>Dry run only: the target exists and the result would be recorded.</summary>
    Accepted,
}

public sealed record ContractResultReport(bool DryRun, IReadOnlyList<ContractResultItemStatus> Items)
{
    public int Count(ContractResultItemStatus status) => Items.Count(i => i == status);
}

/// <summary>Why a batch was refused as a whole. Nothing of the batch is recorded.</summary>
public sealed class ContractResultRejectedException(string code, int? index = null) : Exception(code)
{
    public string Code { get; } = code;

    public int? Index { get; } = index;
}

/// <summary>
/// Records assertion results reported by dbt, Databricks or CI. A batch is checked completely before the first write: a result dated in the
/// future (it would hold the assertion against every later result) or any malformed field refuses the whole batch. Results of a run are recorded
/// once; a result older than the stored one is history only. The expiry of a result comes from the contract, never from the reporter.
/// </summary>
public sealed partial class ContractResultIntake(IDataContractStore store, TimeProvider? timeProvider = null)
{
    public const int MaxResultsPerBatch = 1000;

    /// <summary>How far ahead of the gateway clock a result may be dated.</summary>
    public static readonly TimeSpan AllowedClockSkew = TimeSpan.FromMinutes(5);

    private readonly IDataContractStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<ContractResultReport> RecordAsync(ContractResultBatch batch, string reportedBy, bool dryRun, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(batch);
        ArgumentException.ThrowIfNullOrWhiteSpace(reportedBy);
        Validate(batch);

        var contracts = new Dictionary<string, StoredContract?>(StringComparer.Ordinal);
        var items = new List<ContractResultItemStatus>(batch.Results.Count);
        foreach (var result in batch.Results)
        {
            if (!contracts.TryGetValue(result.ContractId, out var contract))
            {
                contract = await _store.FindByIdAsync(result.ContractId, ct).ConfigureAwait(false);
                contracts[result.ContractId] = contract;
            }

            // Letter case does not distinguish assertion ids. The result is recorded under the stored id.
            var assertion = contract?.Assertions.FirstOrDefault(a => string.Equals(a.AssertionId, result.AssertionId, StringComparison.OrdinalIgnoreCase));
            if (contract is null || assertion is null)
            {
                items.Add(ContractResultItemStatus.UnknownTarget);
                continue;
            }

            if (dryRun)
            {
                items.Add(ContractResultItemStatus.Accepted);
                continue;
            }

            var maxAge = TimeSpan.FromMinutes(contract.ResultMaxAgeMinutes ?? DataContractKeys.DefaultResultMaxAge.TotalMinutes);
            var outcome = await _store.RecordResultAsync(
                new ContractAssertionResult(contract.Id, assertion.AssertionId, result.Passed, result.ReasonCode, batch.Source, batch.RunId, reportedBy, result.EvaluatedAt, result.EvaluatedAt + maxAge),
                ct).ConfigureAwait(false);
            items.Add(outcome.Status switch
            {
                ContractResultStatus.Applied => ContractResultItemStatus.Applied,
                ContractResultStatus.HistoryOnly => ContractResultItemStatus.HistoryOnly,
                ContractResultStatus.Duplicate => ContractResultItemStatus.Duplicate,
                _ => ContractResultItemStatus.UnknownTarget,
            });
        }

        return new ContractResultReport(dryRun, items);
    }

    private void Validate(ContractResultBatch batch)
    {
        if (!Token().IsMatch(batch.Source) || batch.Source.Length > DataContractKeys.MaxSourceLength)
        {
            throw new ContractResultRejectedException("SOURCE_INVALID");
        }

        if (!Token().IsMatch(batch.RunId) || batch.RunId.Length > DataContractKeys.MaxRunIdLength)
        {
            throw new ContractResultRejectedException("RUN_ID_INVALID");
        }

        if (batch.Results.Count == 0)
        {
            throw new ContractResultRejectedException("RESULTS_EMPTY");
        }

        if (batch.Results.Count > MaxResultsPerBatch)
        {
            throw new ContractResultRejectedException("RESULTS_TOO_MANY");
        }

        var latest = _time.GetUtcNow() + AllowedClockSkew;
        for (var i = 0; i < batch.Results.Count; i++)
        {
            var r = batch.Results[i];
            if (string.IsNullOrWhiteSpace(r.ContractId) || r.ContractId.Length > DataContractKeys.MaxIdLength
                || string.IsNullOrWhiteSpace(r.AssertionId) || r.AssertionId.Length > DataContractKeys.MaxAssertionIdLength)
            {
                throw new ContractResultRejectedException("TARGET_INVALID", i);
            }

            if (r.ReasonCode is { Length: > DataContractKeys.MaxReasonLength } || (r.ReasonCode is not null && r.ReasonCode.Any(char.IsControl)))
            {
                throw new ContractResultRejectedException("REASON_INVALID", i);
            }

            if (r.EvaluatedAt > latest)
            {
                throw new ContractResultRejectedException("EVALUATED_AT_IN_FUTURE", i);
            }
        }
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]*$", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 200)]
    private static partial Regex Token();
}
