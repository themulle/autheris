namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

using System;
using System.Linq;

/// <summary>Reports a virtual filter or hard row policy that narrows the rows; never its predicate.</summary>
[TracesMechanism(DecisionTraceMechanism.VirtualFilter)]
public sealed class VirtualFilterTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.VirtualFilter;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var decision = context.Decision;
        var bindings = decision.AppliedVirtualFilterBindings;
        if (decision.MandatoryRowPredicateSql is null && bindings is not { Count: > 0 })
        {
            return ValueTask.FromResult<DecisionTraceEntry?>(null);
        }

        var sourceId = bindings is { Count: > 0 }
            ? string.Join(",", bindings.Select(static b => b.Filter.Id.ToString("D")).Order(StringComparer.Ordinal))
            : null;
        return ValueTask.FromResult<DecisionTraceEntry?>(
            new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RestrictsRows, DecisionTraceSummaries.VirtualFilter, sourceId));
    }
}
