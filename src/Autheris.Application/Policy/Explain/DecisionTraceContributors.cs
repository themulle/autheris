namespace Autheris.Application.Policy.Explain;

using System.Collections.Generic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>The one contributor per mechanism, wired to the same services enforcement uses. A missing optional service means enforcement is skipped too.</summary>
internal static class DecisionTraceContributors
{
    internal static IReadOnlyList<IDecisionTraceContributor> Create(
        IOptions<GatewayOptions>? gatewayOptions,
        IOptions<AnalyticsOptions>? analyticsOptions,
        IProtectionSnapshotProvider? protectionProvider,
        IHitLStepUpEnforcer? hitlStepUpEnforcer,
        IQueryCostQuota? costQuota,
        IWriteBudgetStore? writeBudgetStore) =>
    [
        new RowFilterTraceContributor(),
        new GrantRowScopeTraceContributor(),
        new ColumnMaskingTraceContributor(),
        new VirtualFilterTraceContributor(),
        new AuthorizationHookTraceContributor(),
        new TenantColumnTraceContributor(gatewayOptions ?? Options.Create(new GatewayOptions())),
        new HitLStepUpTraceContributor(hitlStepUpEnforcer),
        new MinimumGroupSizeTraceContributor(analyticsOptions, protectionProvider),
        new RequiredFilterColumnsTraceContributor(),
        new FederatedVirtualFilterTraceContributor(),
        new CostQuotaTraceContributor(costQuota),
        new WriteBudgetTraceContributor(writeBudgetStore)
    ];
}
