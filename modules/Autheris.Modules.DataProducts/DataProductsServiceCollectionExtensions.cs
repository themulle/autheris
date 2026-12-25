namespace Autheris.Modules.DataProducts;

using System;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>Registers the options of the data products module.</summary>
public static class DataProductsServiceCollectionExtensions
{
    /// <summary>
    /// Binds <see cref="DataProductsModuleOptions"/> from <c>Gateway:DataProducts</c> and validates them at startup.
    /// </summary>
    public static IServiceCollection AddDataProductsModule(
        this IServiceCollection services,
        IConfiguration moduleConfiguration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(moduleConfiguration);

        services.AddSingleton<IValidateOptions<DataProductsModuleOptions>, DataProductsModuleOptionsValidator>();
        services.AddOptions<DataProductsModuleOptions>()
            .Bind(moduleConfiguration.GetSection(DataProductsModuleOptions.SectionName))
            .ValidateOnStart();

        services.AddSingleton<Plan.IContractPlanState, Plan.CatalogContractPlanState>();
        services.AddSingleton<Plan.ContractPlanBuilder>();
        services.AddSingleton<Plan.ContractPlanApplier>();

        services.AddScoped<Plan.ContractImportService>();
        services.AddScoped<Glossaries.GlossaryImportService>();

        services.AddSingleton<Kpi.ProductKpiService>();
        services.AddScoped<Export.OdcsExporter>();
        services.AddSingleton<Results.ContractResultIntake>();
        services.AddScoped<Results.ContractEvaluationRetentionJob>();
        services.AddHostedService<Results.ContractEvaluationRetentionService>();

        return services;
    }
}
