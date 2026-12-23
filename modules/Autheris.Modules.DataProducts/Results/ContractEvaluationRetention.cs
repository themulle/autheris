namespace Autheris.Modules.DataProducts.Results;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>Cluster-singleton sweep that deletes evaluation history older than <see cref="Retention"/>; lease <c>dataproducts:contract-evaluations:retention</c>.</summary>
public sealed class ContractEvaluationRetentionService(
    IServiceScopeFactory scopeFactory,
    IDistributedClusterStateProvider clusterState,
    ILogger<ContractEvaluationRetentionService> logger,
    TimeProvider? timeProvider = null)
    : ClusterScheduledService<ContractEvaluationRetentionJob>(scopeFactory, clusterState, logger, timeProvider)
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(6);

    protected override string LeaseKey => "dataproducts:contract-evaluations:retention";

    protected override ClusterSchedule GetSchedule() =>
        new(Enabled: true, Interval: Interval, InitialDelay: TimeSpan.FromMinutes(5), LeaseTtl: TimeSpan.FromMinutes(15), MaxJitter: TimeSpan.FromMinutes(5));
}

/// <summary>One retention sweep of contract evaluations and product load runs. The latest result of every assertion is not history and stays.</summary>
public sealed class ContractEvaluationRetentionJob(IDataContractStore store, IProductLoadRunStore loadRuns, ILogger<ContractEvaluationRetentionJob> logger, TimeProvider? timeProvider = null) : IClusterScheduledJob
{
    /// <summary>How long evaluation history is kept.</summary>
    public static readonly TimeSpan Retention = TimeSpan.FromDays(90);

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task ExecuteAsync(ClusterJobContext context, CancellationToken ct)
    {
        var cutoff = _time.GetUtcNow() - Retention;
        var purged = await store.PurgeEvaluationsAsync(cutoff, ct).ConfigureAwait(false);
        var runs = await loadRuns.PurgeAsync(cutoff, ct).ConfigureAwait(false);
        logger.LogInformation("Retention removed {Evaluations} contract evaluations and {Runs} product load runs older than {Days} days.", purged, runs, Retention.TotalDays);
    }
}
