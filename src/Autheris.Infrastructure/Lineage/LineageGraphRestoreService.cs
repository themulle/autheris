namespace Autheris.Infrastructure.Lineage;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Restores the persisted lineage graph into the in-memory store at startup, so <c>get_data_lineage</c> and the catalog detail answer
/// after a restart without waiting for the next dbt ingestion. A failed load leaves the graph empty (lineage is reported as absent).
/// </summary>
public sealed class LineageGraphRestoreService(LineageGraphStore store, ILogger<LineageGraphRestoreService> logger) : BackgroundService
{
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
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Host shutdown during startup.
        }
    }
}
