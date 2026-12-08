namespace Autheris.Application.Policy.Explain.Contributors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Services;
using Autheris.Domain.Model;

/// <summary>Reports the required filter columns of the table (already part of the catalog); the builder limits them to visible columns.</summary>
[TracesMechanism(DecisionTraceMechanism.RequiredFilterColumns)]
public sealed class RequiredFilterColumnsTraceContributor : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.RequiredFilterColumns;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var table = context.Object;
        if (!RequiredFilterColumnRule.AppliesTo(table))
        {
            return ValueTask.FromResult<DecisionTraceEntry?>(null);
        }

        var columns = new HashSet<string>(table.RequiredFilterColumns, StringComparer.OrdinalIgnoreCase);
        foreach (var group in table.RequiredFilterColumnGroups)
        {
            columns.UnionWith(group);
        }

        return ValueTask.FromResult<DecisionTraceEntry?>(new DecisionTraceEntry(
            0, Mechanism, DecisionTraceEffect.RequiresFilter, DecisionTraceSummaries.RequiredFilterColumns, Columns: columns.ToList()));
    }
}
