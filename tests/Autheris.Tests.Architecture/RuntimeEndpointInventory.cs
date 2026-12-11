using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Interceptors;
using Autheris.Modules.Events;
using Autheris.Modules.Lakehouse;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shouldly;

namespace Autheris.Tests.Architecture;

/// <summary>
/// Builds the real gateway host (Development, OData/MCP/procedures on, SqlEndpoints off, dbt/lakehouse/events/lineage mapped)
/// without starting it and exposes every registered <see cref="RouteEndpoint"/> plus the built service provider.
/// Routes that exist only in Production or only with MCP OAuth discovery are not part of this inventory.
/// </summary>
internal sealed class RuntimeEndpointInventory : IDisposable
{
    private readonly WebApplication _app;

    private RuntimeEndpointInventory(WebApplication app, IReadOnlyList<RouteEndpoint> routes)
    {
        _app = app;
        Routes = routes;
    }

    public IReadOnlyList<RouteEndpoint> Routes { get; }

    public IServiceProvider Services => _app.Services;

    public static RuntimeEndpointInventory Build()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = Environments.Development,
            ContentRootPath = RepositoryScan.RepoRoot
        });

        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:Provider"] = "PostgreSql",
            ["Gateway:GovernanceDb:ConnectionString"] = "Host=localhost;Port=5432;Database=autheris_arch;Username=autheris;Password=test",
            ["Gateway:OData:Enabled"] = "true",
            ["Gateway:DuckDbOlap:Enabled"] = "true",
            ["Gateway:Mcp:Enabled"] = "true",
            ["Gateway:GraphQL:EnableBananaCakePop"] = "true",
            ["Gateway:GraphQL:PersistedQueriesOnly"] = "true",
            ["Gateway:GraphQL:AppScopedTrustedDocuments:Enabled"] = "true",
            ["Gateway:SqlEndpoints:Enabled"] = "false",
            ["Gateway:SqlEndpoints:Procedures:Enabled"] = "true",
            ["Gateway:DataSources:Allowlist:0"] = "procedures",
            ["Gateway:DataSources:Connections:procedures:Provider"] = "PostgreSql",
            ["Gateway:DataSources:Connections:procedures:ConnectionString"] = "Host=localhost;Port=5432;Database=autheris_proc;Username=autheris;Password=test",
            ["Gateway:DataSources:Connections:procedures:DefaultSchema"] = "public",
            ["Gateway:Plugins:Directory"] = string.Empty
        });

        var devReport = DevConfiguration.Apply(builder.Configuration, builder.Environment);
        builder.Services.AddSingleton(devReport);

        builder.Services.AddGatewayTelemetry(builder.Configuration);
        builder.Services.AddDataSourceHierarchicalConfiguration(builder.Configuration);
        var gatewayOptions = builder.Services.AddGatewayOptions(builder.Configuration, builder.Environment);
        builder.Services.AddGatewayInfrastructure(gatewayOptions, builder.Environment);
        builder.Services.AddGatewayAuth(gatewayOptions, builder.Environment);
        var demoDataEnabled = DemoDataSwitch.Resolve(gatewayOptions, builder.Environment.EnvironmentName);
        builder.Services.AddSingleton<IDemoDataSwitch>(new DemoDataSwitch(demoDataEnabled));
        builder.Services.AddGatewayGraphQL(gatewayOptions);
        builder.Services.AddAsyncJobsAndDatasourceTesting(builder.Configuration);
        using var bootstrapLoggerFactory = LoggerFactory.Create(_ => { });
        builder.Services.AddGatewayModules(builder.Configuration, builder.Environment, gatewayOptions, bootstrapLoggerFactory);

        // The events module services are registered so the module handlers bind their services (the module itself is mapped below).
        builder.Services.AddEventsModule(builder.Configuration);

        var app = builder.Build();
        app.UseGatewayPipeline(gatewayOptions);
        app.MapGatewayEndpoints(gatewayOptions);
        new LakehouseModule().MapEndpoints(new ModuleEndpointRegistrar(app, "lakehouse"));
        new Autheris.Modules.Dbt.DbtModule().MapEndpoints(new ModuleEndpointRegistrar(app, "dbt"));
        new EventsModule().MapEndpoints(new ModuleEndpointRegistrar(app, "events"));
        new Autheris.Modules.Lineage.LineageModule().MapEndpoints(new ModuleEndpointRegistrar(app, "lineage"));


        // The host is never started, so wire the mapped data sources into the shared endpoint source the way UseEndpoints
        // does at startup; the generated OpenAPI documents read their routes from it.
        app.UseRouting();
        app.UseEndpoints(_ => { });

        var routes = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .ToList();
        return new RuntimeEndpointInventory(app, routes);
    }

    public void Dispose() => ((IDisposable)_app).Dispose();
}
