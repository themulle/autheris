namespace Autheris.Application.Policy.Explain.Contributors;

using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

using System.Collections.Generic;

/// <summary>Reports the columns that are masked for the caller (the builder intersects them with the visible columns).</summary>
[TracesMechanism(DecisionTraceMechanism.ColumnMasking)]
public sealed class ColumnMaskingTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.ColumnMasking;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var masked = new List<string>();
        foreach (var column in context.Object.Columns)
        {
            if (context.Decision.GetEffectiveColumnAccess(column.ColumnName, context.Object) == ColumnAccessLevel.Mask)
            {
                masked.Add(column.ColumnName);
            }
        }

        return ValueTask.FromResult<DecisionTraceEntry?>(masked.Count == 0
            ? null
            : new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.MasksColumns, DecisionTraceSummaries.ColumnMasking, Columns: masked));
    }
}
