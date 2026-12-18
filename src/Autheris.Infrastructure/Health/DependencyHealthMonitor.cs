using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Hosting;
using Autheris.Domain.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Health;

/// <summary>
/// Evaluates the full health report periodically, so that a shared dependency that is down (governance DB, Redis, audit pipeline,
/// audit chain verification, data sources) is visible although it no longer fails readiness: one gauge
/// <c>autheris.health.component.healthy{component}</c> (1 healthy, 0 unhealthy) and one log line per state change. Component names
/// form a closed set and the descriptions are fixed messages, so neither carries host names or exception text.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.PerNode, "Periodically evaluates local and shared dependency health gauges per node.")]
public sealed class DependencyHealthMonitor : BackgroundService
{
    public const string GaugeName = "autheris.health.component.healthy";

    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);

    private static readonly ConcurrentDictionary<string, int> HealthyByComponent = new(StringComparer.Ordinal);

    // one process-wide gauge (a meter instrument per instance would duplicate the series)
    private static readonly ObservableGauge<int> HealthyGauge = GatewayDiagnostics.Meter.CreateObservableGauge(
        GaugeName,
        ObserveHealthy,
        description: "1 when the last periodic health evaluation found the component healthy, 0 when it was unhealthy (degraded or not ready)");

    private readonly IGatewayHealthCheckService _health;
    private readonly ILogger<DependencyHealthMonitor> _logger;
    private readonly TimeProvider _time;
    private readonly Dictionary<string, bool> _lastState = new(StringComparer.Ordinal);

    public DependencyHealthMonitor(IGatewayHealthCheckService health, ILogger<DependencyHealthMonitor> logger, TimeProvider? timeProvider = null)
    {
        _health = health ?? throw new ArgumentNullException(nameof(health));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _ = HealthyGauge;
    }

    /// <summary>The value the gauge reports for a component (null when it was never evaluated).</summary>
    public static int? GaugeValue(string component) => HealthyByComponent.TryGetValue(component, out var value) ? value : null;

    /// <summary>Runs one evaluation: updates the gauge and logs every state change. Public for tests.</summary>
    public async Task EvaluateOnceAsync(CancellationToken ct = default)
    {
        GatewayHealthReport report;
        try
        {
            report = await _health.CheckHealthAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Periodic health evaluation failed.");
            return;
        }

        foreach (var component in report.Components)
        {
            HealthyByComponent[component.Name] = component.IsHealthy ? 1 : 0;
            var known = _lastState.TryGetValue(component.Name, out var wasHealthy);
            _lastState[component.Name] = component.IsHealthy;
            if (component.IsHealthy)
            {
                if (known && !wasHealthy)
                {
                    _logger.LogInformation("Health component {Component} recovered: {Description}", component.Name, component.Description);
                }
            }
            else if (!known || wasHealthy)
            {
                if (component.AffectsReadiness)
                {
                    _logger.LogError("Health component {Component} is unhealthy; this replica is not ready: {Description}", component.Name, component.Description);
                }
                else
                {
                    _logger.LogWarning(
                        "Shared dependency {Component} is degraded; readiness is unchanged and affected requests fail closed per request: {Description}",
                        component.Name,
                        component.Description);
                }
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The first evaluation waits one interval, so start-up (store initialization, warm-up) is not reported as a state change.
        using var timer = new PeriodicTimer(Interval, _time);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            await EvaluateOnceAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    private static IEnumerable<Measurement<int>> ObserveHealthy()
    {
        foreach (var (component, value) in HealthyByComponent)
        {
            yield return new Measurement<int>(value, new KeyValuePair<string, object?>("component", component));
        }
    }
}
