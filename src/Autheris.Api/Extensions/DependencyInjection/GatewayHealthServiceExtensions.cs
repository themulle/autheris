namespace Autheris.Api.Extensions.DependencyInjection;

using Autheris.Api.Configuration.Validation;
using Autheris.Api.Endpoints.Health;
using Autheris.Application.Common.Interfaces;
using Autheris.Infrastructure.Health;
using Microsoft.Extensions.DependencyInjection;

public static class GatewayHealthServiceExtensions
{
    public static IServiceCollection AddAutherisHealth(this IServiceCollection services)
    {
        services.AddSingleton<AuditChainIntegrityMonitor>();
        services.AddHostedService(sp => sp.GetRequiredService<AuditChainIntegrityMonitor>());
        services.AddHostedService<DmlIdempotencyStoreStartupCheck>();
        // Anonymous /health/ready uses ReadinessProbe (2 s single-flight cache + 5 s shared timeout) over the pod-local checks of
        // GatewayHealthCheckService; the shared dependencies are reported as degraded components only.
        // Data source readiness (Gateway:DataSources:Health): cached SELECT 1 probes through the governed connection factory.
        services.AddSingleton<DataSourceReadinessCheck>();
        services.AddSingleton<GatewayHealthCheckService>();
        services.AddSingleton<IGatewayHealthCheckService>(sp =>
            sp.GetRequiredService<GatewayHealthCheckService>());
        services.AddSingleton<ReadinessProbe>();
        // Shared dependencies no longer fail readiness: a periodic evaluation reports them as a gauge and logs state changes.
        services.AddHostedService<DependencyHealthMonitor>();
        return services;
    }
}
