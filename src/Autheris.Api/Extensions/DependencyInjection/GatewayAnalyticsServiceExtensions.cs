namespace Autheris.Api.Extensions.DependencyInjection;

using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

/// <summary>
/// Registers governed analytical aggregation (#28, #37) and dbt Semantic Layer metric execution services (#38).
/// </summary>
public static class GatewayAnalyticsServiceExtensions
{
    public static IServiceCollection AddGatewayAnalyticsServices(this IServiceCollection services)
    {
        services.AddOptions<AnalyticsOptions>()
            .Configure<IConfiguration>((o, cfg) => cfg.GetSection(AnalyticsOptions.SectionName).Bind(o))
            .ValidateOnStart();

        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<AnalyticsOptions>, AnalyticsOptionsValidator>());

        services.AddOptions<SemanticOptions>()
            .Configure<IConfiguration>((o, cfg) => cfg.GetSection(SemanticOptions.SectionName).Bind(o))
            .ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<SemanticOptions>, SemanticOptionsValidator>());
        services.TryAddSingleton<IGovernedTableReadPlanner, GovernedTableReadPlanner>();
        services.AddSemanticCatalog();
        services.TryAddScoped<IGovernedAggregationService, GovernedAggregationService>();
        services.TryAddScoped<DatabricksMetricViewSemanticBackend>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<ISemanticQueryBackend, DatabricksMetricViewSemanticBackend>());
        services.TryAddEnumerable(ServiceDescriptor.Scoped<ISemanticQueryBackend, SqlEngineSemanticBackend>());
        services.TryAddScoped<ISemanticMetricQueryService, SemanticMetricQueryService>();
        // MCP query_metrics is decided by the access evaluation of the metric query service that runs the query (same scoped instance).
        services.TryAddScoped<ISemanticMetricAccessEvaluator>(sp =>
            sp.GetRequiredService<ISemanticMetricQueryService>() as ISemanticMetricAccessEvaluator
            ?? ActivatorUtilities.CreateInstance<SemanticMetricQueryService>(sp));
        services.TryAddScoped<ISemanticWebSqlExecutionService, SemanticWebSqlExecutionService>();
        services.TryAddScoped(sp => new System.Lazy<ISemanticWebSqlExecutionService>(() => sp.GetRequiredService<ISemanticWebSqlExecutionService>()));
        return services;
    }
}
