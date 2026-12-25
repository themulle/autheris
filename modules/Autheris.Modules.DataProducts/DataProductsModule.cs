namespace Autheris.Modules.DataProducts;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Modules.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Optional module for ODCS data contract and ODPS data product documents, loaded when <c>dataproducts</c> is enabled in
/// <c>Gateway:Modules:Enabled</c>. Everything that decides a read or persists governance state stays in the core.
/// </summary>
public sealed class DataProductsModule : IAutherisModule
{
    public const string ModuleId = "dataproducts";
    public const string RouteGroupPrefix = ApiRoutes.DataProducts;

    private long _maxRequestBytes = DataProductsModuleOptions.DefaultMaxRequestBytes;

    public string Id => ModuleId;

    public IReadOnlyList<string> ConfigurationSections => [DataProductsModuleOptions.SectionName];

    public void ConfigureServices(
        IServiceCollection services,
        IConfiguration moduleConfiguration,
        IModuleHostContext host)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(moduleConfiguration);
        ArgumentNullException.ThrowIfNull(host);

        // The body limit is route metadata, so it is needed before the options are resolved. The validator refuses an invalid value at startup.
        var configured = moduleConfiguration.GetSection(DataProductsModuleOptions.SectionName).Get<DataProductsModuleOptions>()?.MaxRequestBytes;
        _maxRequestBytes = Math.Clamp(configured ?? DataProductsModuleOptions.DefaultMaxRequestBytes, 1, DataProductsModuleOptions.MaxAllowedRequestBytes);
        services.AddDataProductsModule(moduleConfiguration);
    }

    public void MapEndpoints(IModuleEndpointRegistrar endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var group = endpoints.MapGroup(RouteGroupPrefix);
        Endpoints.ContractImportEndpoints.Map(group, _maxRequestBytes);
        Endpoints.GlossaryImportEndpoints.Map(group, _maxRequestBytes);
        Endpoints.ProposalEndpoints.Map(group);
        Endpoints.ContractResultEndpoints.Map(group);
        Endpoints.ContractExportEndpoints.Map(group);
        Endpoints.ProductKpiEndpoints.Map(group);
    }
}
