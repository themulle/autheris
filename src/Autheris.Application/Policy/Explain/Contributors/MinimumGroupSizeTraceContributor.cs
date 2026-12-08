namespace Autheris.Application.Policy.Explain.Contributors;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>Reports the minimum group size of a metric view (applies above 1); the value itself is never part of the trace.</summary>
[TracesMechanism(DecisionTraceMechanism.MinimumGroupSize)]
public sealed class MinimumGroupSizeTraceContributor(
    IOptions<AnalyticsOptions>? analyticsOptions = null,
    IProtectionSnapshotProvider? protectionProvider = null) : IDecisionTraceContributor
{
    private readonly AnalyticsOptions _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();

    public DecisionTraceMechanism Mechanism => DecisionTraceMechanism.MinimumGroupSize;

    public async ValueTask<DecisionTraceEntry?> ContributeAsync(DecisionTraceContext context, CancellationToken ct)
    {
        if (context.Object.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return null;
        }

        var size = await MetricViewMinGroupSize
            .ResolveAsync(context.Object, context.Subject.TenantId, _analyticsOptions, protectionProvider, null, ct)
            .ConfigureAwait(false);
        return size > 1
            ? new DecisionTraceEntry(0, Mechanism, DecisionTraceEffect.SuppressesSmallGroups, DecisionTraceSummaries.MinimumGroupSize)
            : null;
    }
}
