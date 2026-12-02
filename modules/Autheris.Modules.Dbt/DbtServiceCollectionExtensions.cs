namespace Autheris.Modules.Dbt;

using System;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

public static class DbtServiceCollectionExtensions
{
    /// <summary>dbt (data build tool) integration (F-DATA-11): manifest ingestion, exposures, contracts and the verified webhook handler.</summary>
    public static IServiceCollection AddDbtIntegration(this IServiceCollection services) =>
        AddDbtIntegration(services, moduleConfiguration: null);

    /// <summary>dbt (data build tool) integration (F-DATA-11): manifest ingestion, exposures, contracts and the verified webhook handler.</summary>
    public static IServiceCollection AddDbtIntegration(this IServiceCollection services, IConfiguration? moduleConfiguration)
    {
        ArgumentNullException.ThrowIfNull(services);

        var options = DbtModuleOptions.BindAndValidate(moduleConfiguration);
        services.AddSingleton<IValidateOptions<DbtModuleOptions>, DbtModuleOptionsValidator>();
        services.AddOptions<DbtModuleOptions>()
            .Configure(target =>
            {
                target.MaxManifestBytes = options.MaxManifestBytes;
                target.MaxRelationsPerManifest = options.MaxRelationsPerManifest;
                target.MaxPendingDependsOn = options.MaxPendingDependsOn;
            })
            .ValidateOnStart();

        services.TryAddSingleton<ITelemetryMetricsProvider, InMemoryTelemetryMetricsProvider>();
        services.TryAddSingleton<IDbtTestTargetMap, DbtTestTargetMap>();
        services.Replace(ServiceDescriptor.Singleton<IDbtHealthCircuitBreaker, DbtHealthCircuitBreaker>());
        services.AddSemanticCatalog();
        services.TryAddScoped<IDbtSemanticManifestIngestionService, DbtSemanticManifestIngestionService>();
        services.TryAddScoped<IDbtMetadataIngestionService, DbtMetadataIngestionService>();
        services.TryAddScoped<IDbtExposurePublisher, DbtExposurePublisher>();
        services.TryAddScoped<IDbtContractValidator, DbtContractValidator>();
        services.Replace(ServiceDescriptor.Scoped<IDbtCloudWebhookHandler, DbtWebhookReceiver>());

        return services;
    }
}
