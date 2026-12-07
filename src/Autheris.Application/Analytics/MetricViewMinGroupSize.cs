namespace Autheris.Application.Analytics;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>
/// The minimum group size of a metric view, shared by the statement rewriter and the decision trace so both resolve it with the
/// same rules as the governed aggregation path (no request override).
/// </summary>
internal static class MetricViewMinGroupSize
{
    internal static async Task<int> ResolveAsync(
        TableMetadata metricView,
        TenantId tenantId,
        AnalyticsOptions analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider,
        ILogger? logger,
        CancellationToken ct)
    {
        var floor = GovernedAggregationService.BuildOperatorFloor(analyticsOptions, hasExplicitOptions: true, metricView.Identifier);
        // Without a provider catalog lowering is deliberately refused (stricter than the aggregation path).
        var protection = protectionProvider is null
            ? GovernedAggregationService.ProtectionUnavailable()
            : await GovernedAggregationService.LoadProtectionFailClosedAsync(protectionProvider, tenantId, metricView.Identifier, ct).ConfigureAwait(false);
        return GovernedAggregationService.Resolve(metricView, null, floor, analyticsOptions.Privacy, logger, protection).Value;
    }
}
