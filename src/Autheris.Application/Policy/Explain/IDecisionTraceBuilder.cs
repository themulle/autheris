namespace Autheris.Application.Policy.Explain;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Builds the audience-filtered decision trace. Throws <see cref="DecisionTraceUnavailableException"/> instead of returning a partial list.</summary>
public interface IDecisionTraceBuilder
{
    ValueTask<IReadOnlyList<DecisionTraceEntry>> BuildAsync(DecisionTraceContext context, CancellationToken ct);
}
