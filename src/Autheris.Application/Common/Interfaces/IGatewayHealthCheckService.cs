namespace Autheris.Application.Common.Interfaces;

/// <summary>
/// One health component. <paramref name="AffectsReadiness"/> marks a pod-local condition (this replica cannot serve while
/// others could: store not initialized, schema newer than the binary, DANGER switches outside Development). A component without
/// it describes a dependency shared by all replicas (governance DB, Redis, audit store, data sources): when unhealthy it is
/// reported as degraded and never takes the replica out of the load balancer.
/// </summary>
public readonly record struct HealthCheckComponentResult(string Name, bool IsHealthy, string? Description = null, bool AffectsReadiness = false);

/// <summary>
/// A health report. <see cref="IsReady"/> is the pod-local readiness verdict; <see cref="IsHealthy"/> is additionally false
/// when any component (shared dependencies included) is unhealthy, which is reported as degraded.
/// </summary>
public readonly record struct GatewayHealthReport(bool IsReady, IReadOnlyList<HealthCheckComponentResult> Components)
{
    public bool IsHealthy
    {
        get
        {
            if (!IsReady)
            {
                return false;
            }

            foreach (var component in Components)
            {
                if (!component.IsHealthy)
                {
                    return false;
                }
            }

            return true;
        }
    }
}

public interface IGatewayHealthCheckService
{
    /// <summary>
    /// Pod-local readiness only (drives <c>/health/ready</c>). Never fails because a dependency shared by all replicas is down:
    /// requests degrade or fail closed per request instead.
    /// </summary>
    Task<GatewayHealthReport> CheckReadinessAsync(CancellationToken ct = default);

    /// <summary>The full report: the readiness components plus the shared dependencies (degraded when unhealthy).</summary>
    Task<GatewayHealthReport> CheckHealthAsync(CancellationToken ct = default);
}
