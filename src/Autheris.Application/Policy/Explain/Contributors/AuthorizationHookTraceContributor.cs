namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Reports that an authorization hook narrowed the decision; never the hook or plugin name.</summary>
[TracesMechanism(DecisionTraceMechanism.AuthorizationHook)]
public sealed class AuthorizationHookTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.AuthorizationHook;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        foreach (var reason in context.Decision.Reasons)
        {
            if (reason.Code == TraceReasonCodes.AuthorizationHook)
            {
                return ValueTask.FromResult<DecisionTraceEntry?>(new DecisionTraceEntry(
                    0, Mechanism, DecisionTraceEffect.RestrictsRows, DecisionTraceSummaries.AuthorizationHook));
            }
        }

        return ValueTask.FromResult<DecisionTraceEntry?>(null);
    }
}
