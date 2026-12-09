namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Reports a row scope that comes from a grant, a named row policy or an access profile.</summary>
[TracesMechanism(DecisionTraceMechanism.GrantRowScope)]
public sealed class GrantRowScopeTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.GrantRowScope;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var decision = context.Decision;
        string? sourceId = null;
        var profileScope = false;
        foreach (var reason in decision.Reasons)
        {
            if (reason.Code == TraceReasonCodes.AccessProfileRowScope)
            {
                profileScope = true;
                sourceId = reason.SourceId;
                break;
            }
        }

        if (!profileScope && decision.PerCellColumns is null && decision.ColumnSignatures is null)
        {
            return ValueTask.FromResult<DecisionTraceEntry?>(null);
        }

        return ValueTask.FromResult<DecisionTraceEntry?>(
            new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RestrictsRows, DecisionTraceSummaries.GrantRowScope, sourceId));
    }
}
