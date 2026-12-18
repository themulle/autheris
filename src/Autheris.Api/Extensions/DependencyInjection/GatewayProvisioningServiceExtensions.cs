namespace Autheris.Api.Extensions.DependencyInjection;

using Autheris.Application.Governance.Provisioning;
using Microsoft.Extensions.DependencyInjection;

public static class GatewayProvisioningServiceExtensions
{
    public static IServiceCollection AddAutherisProvisioning(this IServiceCollection services)
    {
        // Issue #1122: the Unity Catalog reconciler (idles unless a Databricks data source has a provisioning section).
        services.AddScoped<IUcTableContextSource, UcTableContextSource>();
        services.AddSingleton<UcProvisioningState>();
        services.AddScoped<UcProvisioningReconciler>();
        services.AddHostedService<UcProvisioningService>();
        return services;
    }
}
