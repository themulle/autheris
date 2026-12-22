namespace Autheris.Application.Runtime.Cluster;

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Runtime peer detection. Every replica writes a heartbeat row into the governance database every
/// <see cref="ClusterPeerDetector.HeartbeatInterval"/> and evaluates the other live rows (<see cref="ClusterPeerDetector"/>). The
/// operator-declared replica count is not trusted: a deployment that runs several replicas without shared cluster state (Redis) gets
/// per-replica token revocation, lockout, rate limits and leases, so outside Development it fails closed: the start aborts when two or
/// more other replicas are live, and a conflict found later makes every request (except health probes and metrics) answer
/// <c>503 CLUSTER_TOPOLOGY_CONFLICT</c> until the extra replicas are gone. A failed heartbeat keeps the last verdict (a shared database
/// outage neither raises nor clears a conflict) and marks detection as unavailable. Graceful stop removes the own row.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.PerNode, "Publishes each replica's own heartbeat row and monitors live peer topology.")]
public sealed class ClusterPeerDetectionService : BackgroundService
{
    internal const string ConflictMessage =
        "Several Autheris replicas use this governance database, but shared cluster state is not configured (Caching:Redis:Enabled=false). " +
        "Token revocation, lockout, rate limits and leases would be per replica. Enable Redis for every replica, or run a single replica.";

    private static readonly TimeSpan RemoveTimeout = TimeSpan.FromSeconds(5);

    // Process-wide gauge values (index 0: live replicas, index 1: 1 while a conflict is detected); the array reference never changes.
    private static readonly long[] GaugeValues = new long[2];

    private static readonly ObservableGauge<long> LiveNodesGauge = GatewayDiagnostics.Meter.CreateObservableGauge(
        "autheris_cluster_live_nodes",
        static () => Volatile.Read(ref GaugeValues[0]),
        description: "Live gateway replicas seen in the governance database heartbeat table, including this one");

    private static readonly ObservableGauge<long> ConflictGauge = GatewayDiagnostics.Meter.CreateObservableGauge(
        "autheris_cluster_topology_conflict",
        static () => Volatile.Read(ref GaugeValues[1]),
        description: "1 while several replicas run without shared cluster state (requests fail closed outside Development)");

    private readonly IClusterNodeRegistry _registry;
    private readonly ClusterPeerState _state;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<ClusterPeerDetectionService> _logger;
    private readonly TimeProvider _time;
    private readonly bool _development;
    private readonly ClusterNodeIdentity _identity;

    public ClusterPeerDetectionService(
        IClusterNodeRegistry registry,
        ClusterPeerState state,
        IOptions<GatewayOptions> options,
        IHostEnvironment environment,
        ILogger<ClusterPeerDetectionService> logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(environment);
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _state = state ?? throw new ArgumentNullException(nameof(state));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _development = environment.IsDevelopment();
        _identity = new ClusterNodeIdentity(
            Guid.NewGuid().ToString("N"),
            NodeName(),
            ClusterTopology.HasSharedClusterState(options.Value));
        _state.SetEnforced(!_development);
    }

    /// <summary>The id of this process in the heartbeat table.</summary>
    public string NodeId => _identity.NodeId;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        _ = LiveNodesGauge;
        _ = ConflictGauge;
        var verdict = await BeatAsync(atStartup: true, cancellationToken).ConfigureAwait(false);
        if (verdict?.Status == ClusterTopologyStatus.Conflict && !_development)
        {
            // Rows of recently crashed predecessors stay "live" for one liveness window. Before the start aborts, the topology is evaluated
            // again until that window has passed: a peer that does not refresh its heartbeat is gone, a real second replica keeps refreshing.
            verdict = await ReevaluateStartupConflictAsync(cancellationToken).ConfigureAwait(false) ?? verdict;
        }

        if (verdict?.Status == ClusterTopologyStatus.Conflict && !_development)
        {
            // Leave no row behind: the aborted process must not count as a live replica for the others.
            await RemoveOwnRowAsync().ConfigureAwait(false);
            throw new InvalidOperationException("Cluster topology conflict: " + ConflictMessage);
        }

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Re-evaluates a startup conflict once per heartbeat until <see cref="ClusterPeerDetector.Liveness"/> has passed (plus one second), stopping as
    /// soon as the verdict clears. Returns the last verdict, or null when a heartbeat failed (the caller keeps the earlier verdict).
    /// Cancellable through <paramref name="ct"/> (the host start token); time is read from the injected <see cref="TimeProvider"/>.
    /// </summary>
    private async Task<ClusterTopologyVerdict?> ReevaluateStartupConflictAsync(CancellationToken ct)
    {
        _logger.LogWarning("Cluster topology conflict at start; waiting up to {Seconds} s for peers that no longer refresh their heartbeat before aborting.", (int)ClusterPeerDetector.Liveness.TotalSeconds);
        var window = ClusterPeerDetector.Liveness + TimeSpan.FromSeconds(1);
        var waited = TimeSpan.Zero;
        ClusterTopologyVerdict? verdict = null;
        try
        {
            while (waited < window)
            {
                var delay = window - waited < ClusterPeerDetector.HeartbeatInterval ? window - waited : ClusterPeerDetector.HeartbeatInterval;
                await Task.Delay(delay, _time, ct).ConfigureAwait(false);
                waited += delay;
                verdict = await BeatAsync(atStartup: true, ct).ConfigureAwait(false);
                if (verdict?.Status != ClusterTopologyStatus.Conflict)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            await RemoveOwnRowAsync().ConfigureAwait(false);
            throw;
        }

        return verdict;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await Task.Delay(ClusterPeerDetector.HeartbeatInterval, _time, stoppingToken).ConfigureAwait(false);
                await BeatAsync(atStartup: false, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Host shutdown.
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await RemoveOwnRowAsync().ConfigureAwait(false);
    }

    /// <summary>One heartbeat and evaluation. Returns null when the heartbeat failed. Internal as a deterministic test seam.</summary>
    internal async Task<ClusterTopologyVerdict?> BeatAsync(bool atStartup, CancellationToken ct)
    {
        ClusterMembership membership;
        try
        {
            membership = await _registry.HeartbeatAsync(_identity, ClusterPeerDetector.Liveness, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (_state.DetectionAvailable || atStartup)
            {
                // Type only: provider messages can carry connection details.
                _logger.LogWarning(
                    "Cluster peer detection heartbeat failed ({ErrorType}); the last verdict ({Status}) stays in effect.",
                    ex.GetType().Name, _state.Status);
            }

            _state.RecordUnavailable();
            return null;
        }

        var previous = _state.Status;
        var verdict = ClusterPeerDetector.Evaluate(
            membership,
            _identity.SharedState,
            atStartup,
            ClusterPeerDetector.RolloutGrace(_options.Value.HighAvailability.TerminationGracePeriodSeconds));
        var liveNodeIds = new HashSet<string>(StringComparer.Ordinal) { _identity.NodeId };
        foreach (var peer in membership.LivePeers)
        {
            if (!string.IsNullOrWhiteSpace(peer.NodeId))
            {
                liveNodeIds.Add(peer.NodeId);
            }
        }

        _state.Record(verdict, _identity.NodeId, liveNodeIds.OrderBy(static id => id, StringComparer.Ordinal).ToArray());
        Volatile.Write(ref GaugeValues[0], verdict.LiveNodes);
        Volatile.Write(ref GaugeValues[1], verdict.Status == ClusterTopologyStatus.Conflict ? 1 : 0);
        LogTransition(previous, verdict);
        return verdict;
    }

    private void LogTransition(ClusterTopologyStatus previous, ClusterTopologyVerdict verdict)
    {
        if (previous == verdict.Status)
        {
            return;
        }

        switch (verdict.Status)
        {
            case ClusterTopologyStatus.Conflict when _development:
                _logger.LogWarning("Cluster topology conflict ({LiveNodes} live replicas, Development: not enforced). {Message}", verdict.LiveNodes, ConflictMessage);
                break;
            case ClusterTopologyStatus.Conflict:
                _logger.LogCritical("Cluster topology conflict ({LiveNodes} live replicas): requests fail closed with 503 CLUSTER_TOPOLOGY_CONFLICT. {Message}", verdict.LiveNodes, ConflictMessage);
                break;
            case ClusterTopologyStatus.RolloutOverlap:
                _logger.LogInformation("Another replica uses the governance database without shared cluster state; tolerated as a rolling replacement within the rollout grace.");
                break;
            default:
                _logger.LogInformation("Cluster peer detection: {Status} ({LiveNodes} live replicas).", verdict.Status, verdict.LiveNodes);
                break;
        }
    }

    private async Task RemoveOwnRowAsync()
    {
        try
        {
            using var timeout = new CancellationTokenSource(RemoveTimeout);
            await _registry.RemoveAsync(_identity.NodeId, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // The row expires after the liveness window anyway.
            _logger.LogDebug("Removing the cluster heartbeat row failed ({ErrorType}).", ex.GetType().Name);
        }
    }

    private static string NodeName()
    {
        var name = Environment.MachineName;
        return name.Length > 128 ? name[..128] : name;
    }
}
