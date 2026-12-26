namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// One semantic model a statement read: its backing table, the metrics that were asked for with their input metrics, and the policy the read
/// was decided under. With it the same decision can be asked again before a stored result is handed out.
/// </summary>
internal sealed record SemanticModelRead(
    string Model, TableIdentifier Table, IReadOnlyList<DbtMetric> Metrics, IReadOnlyList<DbtMetric> InputMetrics, AsyncJobTablePolicySnapshot Snapshot,
    SemanticGroupSizeBasis GroupSize)
{
    /// <summary>
    /// The decision a new query of the same metrics gets (<see cref="SemanticModelAccessDecider"/>): the backing table, the grants on the model
    /// and the metrics, and an explicit Deny on one of them or on an input metric. Null when it cannot be asked, or when a new query would
    /// apply another minimum group size.
    /// </summary>
    public async Task<TableAccessDecision?> DecideAsync(IServiceProvider services, ClaimsPrincipal user, TableMetadata table, CancellationToken ct)
    {
        if (user.GetUserSid() is not { } userSid
            || services.GetService<IAccessDecisionPoint>() is not { } decisionPoint
            || services.GetService<IConsentRepository>() is not { } consents)
        {
            return null;
        }

        var decider = new SemanticModelAccessDecider(decisionPoint, consents, services.GetService<IIndividualGrantLimits>(), services.GetService<TimeProvider>());
        var (decision, byMetricGrant) = await decider.DecideAsync(user, userSid, table, Metrics, InputMetrics, Model, ct).ConfigureAwait(false);
        return GroupSize == SemanticGroupSizeBasis.Of(table, byMetricGrant) ? decision : null;
    }
}

/// <summary>What the catalog and the grant of the caller say about the minimum group size of a semantic query over a table.</summary>
internal readonly record struct SemanticGroupSizeBasis(int? Minimum, bool NonPersonal, bool ByMetricGrant)
{
    public static SemanticGroupSizeBasis Of(TableMetadata table, bool byMetricGrant) =>
        new(table.EffectiveMinGroupSize, table.NonPersonal == true && !ClassificationMetadata.IsTableSensitive(table), byMetricGrant);
}
