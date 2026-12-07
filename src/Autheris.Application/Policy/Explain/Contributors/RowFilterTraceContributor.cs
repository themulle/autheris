namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Model;

/// <summary>Reports the owner or consent row filter with the fixed disclosure text; never the predicate.</summary>
[TracesMechanism(DecisionTraceMechanism.RowFilter)]
public sealed class RowFilterTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.RowFilter;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var described = RowFilterDisclosure.Describe(context.Decision);
        if (described.Count == 0)
        {
            return ValueTask.FromResult<DecisionTraceEntry?>(null);
        }

        string? sourceId = null;
        foreach (var reason in context.Decision.Reasons)
        {
            if (reason.Code == TraceReasonCodes.RowFilter)
            {
                sourceId = reason.SourceId;
                break;
            }
        }

        return ValueTask.FromResult<DecisionTraceEntry?>(
            new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RestrictsRows, described[0], sourceId));
    }
}
