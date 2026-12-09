namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Domain.Model;

/// <summary>
/// Reports that writes are bounded by a write budget (only "applies"; never a number). The budget store is never asked to acquire a slot.
/// </summary>
[TracesMechanism(DecisionTraceMechanism.WriteBudget)]
public sealed class WriteBudgetTraceContributor(IWriteBudgetStore? store = null) : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.WriteBudget;

    internal static bool IsWriteOperation(AccessOperation operation) =>
        operation is AccessOperation.Insert or AccessOperation.Update or AccessOperation.Delete;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct) =>
        ValueTask.FromResult<DecisionTraceEntry?>(store is not null && IsWriteOperation(context.Operation)
            ? new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.LimitsWrites, DecisionTraceSummaries.WriteBudget)
            : null);
}
