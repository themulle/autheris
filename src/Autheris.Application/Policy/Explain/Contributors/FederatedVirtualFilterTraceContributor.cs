namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Model;

/// <summary>Reports a virtual filter the gateway enforces itself because the federated upstream cannot evaluate it.</summary>
[TracesMechanism(DecisionTraceMechanism.FederatedVirtualFilter)]
public sealed class FederatedVirtualFilterTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.FederatedVirtualFilter;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct) =>
        ValueTask.FromResult<DecisionTraceEntry?>(VirtualFilterFederationPlanner.RequiresEnforcement(context.Object, context.Decision)
            ? new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RestrictsRows, DecisionTraceSummaries.FederatedVirtualFilter)
            : null);
}
