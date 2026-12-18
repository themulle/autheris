namespace Autheris.Infrastructure.Lineage;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Restores the persisted lineage graph into the in-memory store at startup, so <c>get_data_lineage</c> and the catalog detail answer
/// after a restart without waiting for the next dbt ingestion. A failed load leaves the graph empty (lineage is reported as absent).
/// Afterwards it polls the persisted graph version every <see cref="PollInterval"/> and reloads the graph when another replica ingested,
/// so every replica converges on the persisted graph. A failed poll keeps the current graph and is retried on the next tick.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.PerNode, "Restores and polls persisted lineage graph updates into each node's local store.")]
public sealed class LineageGraphRestoreService(LineageGraphStore store, ILogger<LineageGraphRestoreService> logger, TimeProvider? timeProvider = null) : BackgroundService
{
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(30);

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            if (await store.RestoreAsync(stoppingToken).ConfigureAwait(false))
            {
                logger.LogInformation("Restored the lineage graph: {Count} nodes.", store.Count);
            }
            else
            {
                logger.LogWarning("LINEAGE_RESTORE_FAILED: the persisted lineage graph could not be loaded; lineage stays empty until the next ingestion.");
            }

            using var timer = new PeriodicTimer(PollInterval, _time);
            var failing = false;
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                failing = await PollOnceAsync(failing, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Host shutdown.
        }
    }

    /// <summary>One reload check; returns whether it failed. Only the first failure of a streak is logged as a warning.</summary>
    internal async Task<bool> PollOnceAsync(bool failing, CancellationToken ct)
    {
        try
        {
            if (await store.ReloadIfChangedAsync(ct).ConfigureAwait(false))
            {
                logger.LogInformation("Reloaded the lineage graph after a change on another replica: {Count} nodes.", store.Count);
            }

            if (failing)
            {
                logger.LogInformation("The lineage graph reload succeeded again.");
            }

            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            if (!failing)
            {
                logger.LogWarning(ex, "LINEAGE_RELOAD_FAILED: the persisted lineage graph could not be reloaded; the current graph stays in use.");
            }

            return true;
        }
    }
}
