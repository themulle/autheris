using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// #1936: periodic maintenance of the stored datasource secrets: re-encrypts rows (and retained previous versions) that are not under the
/// primary key-encryption key, after a key rotation, and purges expired previous versions. One replica runs a pass under the lease
/// <see cref="LeaseKey"/>; without a reachable cluster state store the pass runs anyway, because every row change is a compare-and-replace
/// and concurrent passes are safe. Logs counts only, never references or values.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.Leased, "Re-encrypts and purges retained datasource secrets under a fenced distributed lease.")]
public sealed class DatasourceSecretMaintenanceService(
    IKeyVaultSecretProvider secretProvider,
    IDistributedClusterStateProvider clusterState,
    ILogger<DatasourceSecretMaintenanceService> logger,
    TimeProvider? timeProvider = null) : BackgroundService
{
    /// <summary>Cluster lease of one maintenance pass.</summary>
    public const string LeaseKey = "datasource-secrets:maintenance";

    private static readonly TimeSpan LeaseTtl = TimeSpan.FromMinutes(2);

    /// <summary>Delay before the first pass after startup.</summary>
    public static readonly TimeSpan InitialDelay = TimeSpan.FromMinutes(1);

    /// <summary>Interval between passes.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private const int BatchSize = 100;

    private readonly IDistributedClusterStateProvider _clusterState = clusterState ?? throw new ArgumentNullException(nameof(clusterState));
    private readonly ILogger _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (secretProvider is not IDatasourceSecretMaintenance)
        {
            return;
        }

        try
        {
            await Task.Delay(InitialDelay, _time, stoppingToken).ConfigureAwait(false);
            while (!stoppingToken.IsCancellationRequested)
            {
                await RunLeasedAsync(stoppingToken).ConfigureAwait(false);
                await Task.Delay(Interval, _time, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutdown
        }
    }

    private async Task RunLeasedAsync(CancellationToken ct)
    {
        var outcome = await ClusterLeaseRunner.TryRunAsync(_clusterState, LeaseKey, LeaseTtl, (_, token) =>
        {
            RunOnce(token);
            return Task.CompletedTask;
        }, ct).ConfigureAwait(false);
        if (outcome == ClusterLeaseOutcome.StateUnavailable)
        {
            RunOnce(ct);
        }
    }

    /// <summary>One maintenance pass; never throws (a failing pass is logged and retried at the next interval).</summary>
    public DatasourceSecretMaintenanceResult? RunOnce(CancellationToken ct)
    {
        if (secretProvider is not IDatasourceSecretMaintenance maintenance)
        {
            return null;
        }

        try
        {
            var result = maintenance.RunMaintenance(BatchSize, ct);
            if (result.Reencrypted > 0 || result.Purged > 0)
            {
                _logger.LogInformation(
                    "DatasourceSecretMaintenance: re-encrypted {Reencrypted} secret(s) under the primary key {TargetKekId}, purged {Purged} expired previous version(s); complete: {Complete}.",
                    result.Reencrypted, result.TargetKekId, result.Purged, result.Complete);
            }

            if (result.Deferred > 0)
            {
                _logger.LogWarning(
                    "DatasourceSecretMaintenance: {Deferred} secret(s) are under the secondary key-encryption key and were not moved to the primary key {TargetKekId}; configure the swapped keys (new key as primary, old key as previous) on every replica.",
                    result.Deferred, result.TargetKekId);
            }

            if (result.Unreadable > 0)
            {
                _logger.LogWarning(
                    "DatasourceSecretMaintenance: {Unreadable} secret(s) are under a key that is neither the primary, the secondary nor the previous key-encryption key; they stay unreadable (fail closed) until that key is configured as previous.",
                    result.Unreadable);
            }

            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("DatasourceSecretMaintenance failed ({ExceptionType}); retrying at the next interval.", ex.GetType().Name);
            return null;
        }
    }
}
