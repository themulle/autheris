namespace Autheris.Application.Policy.Explain.Contributors;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Reports the tenant-column scope of governed SQL. A table that requires a tenant column but has none makes the resolution throw,
/// so the trace is unavailable instead of silently omitting the entry (fail closed).
/// </summary>
[TracesMechanism(DecisionTraceMechanism.TenantColumn)]
public sealed class TenantColumnTraceContributor(IOptions<GatewayOptions> options) : IDecisionTraceContributor
{
    private readonly IOptions<GatewayOptions> _options = options ?? throw new ArgumentNullException(nameof(options));

    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.TenantColumn;

    public ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        var column = TenantColumnScope.Resolve(context.Object, _options.Value.DataSources);
        return ValueTask.FromResult<DecisionTraceEntry?>(column is null
            ? null
            : new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.RestrictsRows, DecisionTraceSummaries.TenantColumn));
    }
}
