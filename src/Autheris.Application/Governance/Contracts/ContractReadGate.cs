namespace Autheris.Application.Governance.Contracts;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public enum ContractGateOutcome
{
    /// <summary>No contract applies, or the contract is satisfied.</summary>
    Allow = 0,

    /// <summary>The read is served and the answer carries the reason code and time as a warning.</summary>
    Warn = 1,

    /// <summary>The read is refused.</summary>
    Deny = 2
}

/// <summary>The reason codes a gate decision can carry. They are the whole disclosure to a caller: never a rule text or a column name.</summary>
public static class ContractGateReasons
{
    public const string Broken = "CONTRACT_BROKEN";
    public const string NotEvaluated = "CONTRACT_NOT_EVALUATED";
    public const string StateUnavailable = "CONTRACT_STATE_UNAVAILABLE";
}

/// <summary>The answer of the gate for one table. <paramref name="EvaluatedAt"/> is the time of the newest result behind a broken verdict.</summary>
public sealed record ContractGateDecision(ContractGateOutcome Outcome, string? ReasonCode = null, DateTimeOffset? EvaluatedAt = null)
{
    public static ContractGateDecision Allow { get; } = new(ContractGateOutcome.Allow);

    public bool IsDenied => Outcome == ContractGateOutcome.Deny;
}

/// <summary>
/// Decides whether the contract of a table lets a read through. It is the one place that applies the contract state rules, and it lives in the
/// core, so a contract in <see cref="ContractEnforcement.Block"/> mode stays enforced when no module is loaded. A host-only port.
/// Nothing calls the gate yet, so no contract affects a read: enforcement stays off until the owner agrees, and the decision point then gets its single
/// call, off by default.
/// </summary>
public interface IContractReadGate
{
    ValueTask<ContractGateDecision> EvaluateAsync(TableIdentifier table, CancellationToken ct = default);
}

/// <summary>
/// The state rules:
/// <list type="bullet">
/// <item>A table without a contract, a contract in <see cref="ContractEnforcement.Off"/> mode and a draft contract never restrict a read.</item>
/// <item>Only critical assertions count. A critical assertion is broken when its latest result failed or when a passing result has expired (or has
/// no expiry: unknown is not fresh). An assertion that never had a result is not broken, it is not evaluated yet.</item>
/// <item><see cref="ContractEnforcement.Warn"/> warns while a critical assertion is broken.</item>
/// <item><see cref="ContractEnforcement.Block"/> is armed once every critical assertion has a result; an armed contract with a broken critical
/// assertion denies. Until it is armed the gate warns instead, so a contract is never enforced on a state nobody has reported yet.</item>
/// <item>When the contract state cannot be read, a table whose last known contract is enforced in <see cref="ContractEnforcement.Block"/> mode is
/// denied, and so is every table while no state was ever loaded. Missing or unreadable state never opens a blocked table.</item>
/// </list>
/// </summary>
public sealed class ContractReadGate(IDataContractSnapshotProvider snapshots, TimeProvider? timeProvider = null) : IContractReadGate
{
    private readonly IDataContractSnapshotProvider _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async ValueTask<ContractGateDecision> EvaluateAsync(TableIdentifier table, CancellationToken ct = default)
    {
        ContractStateView view;
        try
        {
            view = await _snapshots.GetAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Fail closed: any failure of the state provider denies the read.
        catch (Exception)
        {
            return Unavailable();
        }
#pragma warning restore CA1031

        if (view.Snapshot is not { } snapshot)
        {
            return Unavailable();
        }

        if (!snapshot.ByTableKey.TryGetValue(DataContractKeys.TableKey(table), out var contract) || !IsEnforced(contract))
        {
            return ContractGateDecision.Allow;
        }

        if (view.IsStale && contract.Enforcement == ContractEnforcement.Block)
        {
            return Unavailable();
        }

        return Evaluate(contract, _time.GetUtcNow());
    }

    private static ContractGateDecision Unavailable() => new(ContractGateOutcome.Deny, ContractGateReasons.StateUnavailable);

    private static bool IsEnforced(StoredContract contract) =>
        contract.Enforcement != ContractEnforcement.Off && contract.Status != DataContractStatus.Draft;

    private static ContractGateDecision Evaluate(StoredContract contract, DateTimeOffset now)
    {
        var critical = contract.Assertions.Where(a => a.Severity == AssertionSeverity.Critical).ToList();
        var broken = critical.Where(a => IsBroken(a, now)).ToList();
        var evaluatedAt = broken.Select(a => a.EvaluatedAt).Where(t => t.HasValue).Max();
        var armed = critical.All(a => a.State != AssertionState.Unknown);

        if (broken.Count == 0)
        {
            return contract.Enforcement == ContractEnforcement.Block && !armed
                ? new ContractGateDecision(ContractGateOutcome.Warn, ContractGateReasons.NotEvaluated)
                : ContractGateDecision.Allow;
        }

        var deny = contract.Enforcement == ContractEnforcement.Block && armed;
        return new ContractGateDecision(deny ? ContractGateOutcome.Deny : ContractGateOutcome.Warn, ContractGateReasons.Broken, evaluatedAt);
    }

    private static bool IsBroken(StoredAssertion assertion, DateTimeOffset now) => assertion.State switch
    {
        AssertionState.Fail => true,
        AssertionState.Pass => assertion.ExpiresAt is not { } expires || expires <= now,
        _ => false
    };
}
