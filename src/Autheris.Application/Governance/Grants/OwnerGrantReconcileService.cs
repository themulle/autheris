namespace Autheris.Application.Governance.Grants;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// Cluster-singleton ticker (lease <c>governance:owner-grant-reconcile</c>) that converges the owner grants of every governance domain and data
/// product to the stored owner. It repairs what an interrupted ownership change, a lost request or a table assignment that raced an owner
/// change left behind.
/// </summary>
public sealed class OwnerGrantReconcileService(
    IServiceScopeFactory scopeFactory,
    IDistributedClusterStateProvider clusterState,
    ILogger<OwnerGrantReconcileService> logger,
    TimeProvider? timeProvider = null)
    : ClusterScheduledService<OwnerGrantReconcileJob>(scopeFactory, clusterState, logger, timeProvider)
{
    protected override string LeaseKey => "governance:owner-grant-reconcile";

    protected override ClusterSchedule GetSchedule() => new(
        Enabled: true,
        Interval: TimeSpan.FromMinutes(15),
        InitialDelay: TimeSpan.FromMinutes(2),
        LeaseTtl: TimeSpan.FromMinutes(10),
        MaxJitter: TimeSpan.FromSeconds(30));
}

/// <summary>One tick of <see cref="OwnerGrantReconcileService"/>.</summary>
public sealed class OwnerGrantReconcileJob(
    ContainerOwnerGrantReconciler reconciler,
    ILogger<OwnerGrantReconcileJob> logger) : IClusterScheduledJob
{
    public async Task ExecuteAsync(ClusterJobContext context, CancellationToken ct)
    {
        var result = await reconciler.ReconcileAllAsync(ContainerOwnerGrantReconciler.SystemActor, ct).ConfigureAwait(false);
        if (result.ChangedGrants > 0 || result.Failed > 0)
        {
            logger.LogInformation(
                "Owner grant reconcile finished: {Containers} containers, {Changed} grants changed, {Failed} containers failed.",
                result.Containers, result.ChangedGrants, result.Failed);
        }
    }
}
