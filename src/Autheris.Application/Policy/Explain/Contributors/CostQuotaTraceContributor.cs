namespace Autheris.Application.Policy.Explain.Contributors;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Reports that statements are metered against a cost quota. Only "applies" is stated: no limit, balance or exhausted state.
/// The metering rule is the transport gate of the executor plus the read-only quota inspection; nothing is reserved.
/// </summary>
[TracesMechanism(DecisionTraceMechanism.CostQuota)]
public sealed class CostQuotaTraceContributor(IQueryCostQuota? costQuota = null) : IDecisionTraceContributor
{
    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.CostQuota;

    /// <summary>The metering decision of the statement transports, expressed for an access transport.</summary>
    internal static bool IsMeteredTransport(AccessTransport transport) => transport switch
    {
        AccessTransport.GraphQl => true,
        AccessTransport.Rest or AccessTransport.OData => SqlTransports.IsCostMetered(SqlTransports.Rest),
        _ => SqlTransports.IsCostMetered(transport.ToString())
    };

    public async ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        if (costQuota is null || !IsMeteredTransport(context.Transport))
        {
            return null;
        }

        if (costQuota is not IQueryCostQuotaInspector inspector)
        {
            throw new InvalidOperationException("The registered cost quota does not expose its read-only inspection.");
        }

        return await inspector.IsMeteredAsync(context.Subject.Principal, ct).ConfigureAwait(false)
            ? new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.LimitsCost, DecisionTraceSummaries.CostQuota)
            : null;
    }
}
