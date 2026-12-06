namespace Autheris.Api.Extensions.DependencyInjection;

using System;
using Autheris.Api.Mcp;
using Autheris.Application.Governance;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Pruning;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Options;
using Autheris.GraphQL.Mcp;
using Microsoft.Extensions.DependencyInjection;

public static class GatewayMcpServiceExtensions
{
    public static IServiceCollection AddAutherisMcp(
        this IServiceCollection services,
        GatewayOptions gatewayOptions)
    {
        // Model Context Protocol (MCP) Server & AI Data Guardrails
        services.AddSingleton<ISemanticPromptGuardrail, SemanticPromptGuardrail>();
        services.AddSingleton<AgentOutputGuard>();
        services.AddSingleton<Autheris.Application.Common.Errors.IErrorCodeRegistry>(Autheris.Api.Errors.ErrorCodeRegistry.Instance);
        services.AddSingleton<Autheris.Application.Docs.Interfaces.IDocSearchService, Autheris.Application.Docs.Services.InMemoryDocSearchService>();
        services.AddSingleton<Autheris.Application.Docs.Interfaces.IDocIngestor, Autheris.Application.Docs.Services.MarkdownDocIngestor>();
        services.AddSingleton<Autheris.Application.Docs.Interfaces.IUniversalDocStore, Autheris.Application.Docs.Services.GovernanceDocStore>();
        services.AddOptions<DocsOptions>()
            .Configure<Microsoft.Extensions.Configuration.IConfiguration>((o, cfg) =>
            {
                var section = cfg.GetSection(DocsOptions.SectionName);
                if (!section.Exists())
                {
                    section = cfg.GetSection($"Gateway:{DocsOptions.SectionName}");
                }
                Microsoft.Extensions.Configuration.ConfigurationBinder.Bind(section, o);
            })
            .ValidateOnStart();
        services.AddSingleton<Microsoft.Extensions.Options.IValidateOptions<DocsOptions>, Autheris.Application.Docs.Services.DocsOptionsValidator>();
        services.AddSingleton<IGoldenQueryService, GoldenQueryService>();
        services.AddScoped<ISemanticMcpCompiler, SemanticMcpCompiler>();
        services.AddScoped<IMcpDatasetCatalog, McpDatasetCatalog>();
        // Issue #1069: version-tracked, background-refreshed GraphQL catalog map reusing snapshot and GraphQL module state.
        services.AddSingleton<IGraphQlCatalogMap>(sp =>
        {
            var governed = sp.GetService<Autheris.Application.Common.Interfaces.IGovernanceRepository>() is not null;
            return new CatalogGraphQlMap(
                sp.GetRequiredService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>(),
                sp.GetRequiredService<Autheris.Application.Common.Interfaces.ITableRelationRepository>(),
                versionProvider: governed ? sp.GetService<Autheris.Application.Catalog.ICatalogVersionProvider>() : null,
                snapshotProvider: governed ? sp.GetService<Autheris.Application.Catalog.ICatalogSnapshotProvider>() : null,
                eventBus: sp.GetService<Autheris.Application.Common.Interfaces.IEventBus>(),
                typeModule: sp.GetService<Autheris.GraphQL.Catalog.CatalogGraphQlTypeModule>(),
                crossSourceEnabled: gatewayOptions.IsCrossSourceEnabled,
                refreshInterval: TimeSpan.FromSeconds(gatewayOptions.GraphQL.CatalogSchemaRefreshSeconds),
                timeProvider: sp.GetService<TimeProvider>(),
                logger: sp.GetService<Microsoft.Extensions.Logging.ILogger<CatalogGraphQlMap>>());
        });
        services.AddTransient<IPreFlightQuerySimulator, PreFlightQuerySimulator>();
        services.AddSingleton<IMcpProvenanceEnricher, McpProvenanceEnricher>();
        // 115 C-115-8: one startup snapshot drives the registry, the guardrail, the dispatcher, the resources and the route mapping.
        services.AddSingleton<IReadPathSwitches>(sp => ReadPathSwitches.From(sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value));
        services.AddSingleton<IMcpToolRegistry, McpToolRegistry>();
        services.AddSingleton<Autheris.Api.Hosting.Warmup.IStartupWarmup, Autheris.Api.Hosting.Warmup.McpSerializationWarmup>();
        services.AddSingleton<ISemanticToolPruner, SemanticToolPruner>();
        services.AddSingleton<IPersistedToolValidator, PersistedToolValidator>();
        services.AddScoped<IApiDispatcherService, ApiDispatcherService>();
        services.AddScoped<IMcpResourceProvider, McpResourceProvider>();
        services.AddScoped<IMcpToolExecutionHandler, McpToolExecutionHandler>();
        services.AddScoped<IMcpQueryExecutor, GatewayMcpQueryExecutor>();
        GatewayMcpServer.AddGatewayMcpServer(services, gatewayOptions);
        services.AddScoped<IAiDataGuardrailService, AiDataGuardrailService>();
        // Issue #1109: the discovery waits for the executor build in the background; readiness is gated on its state.
        services.AddSingleton<McpSchemaDiscoveryService>();
        services.AddSingleton<IMcpSchemaDiscoveryState>(sp => sp.GetRequiredService<McpSchemaDiscoveryService>());
        services.AddHostedService(sp => sp.GetRequiredService<McpSchemaDiscoveryService>());
        services.AddSingleton<Autheris.Application.Docs.Services.DocIndexRefreshService>();
        services.AddSingleton<Autheris.Application.Docs.Interfaces.IDocIndexReadiness>(sp => sp.GetRequiredService<Autheris.Application.Docs.Services.DocIndexRefreshService>());
        services.AddHostedService(sp => sp.GetRequiredService<Autheris.Application.Docs.Services.DocIndexRefreshService>());
        services.AddHostedService<Autheris.Infrastructure.Docs.LegacyDocFileImporter>();

        // Human-in-the-Loop Step-Up Approval (F-AI-05)
        GatewaySecurityServiceExtensions.TryAddHitLStepUpServices(services);

        // Governance Access Plans & Control Plane (Track E, ADR-03, ADR-05, R-60..R-64)
        services.AddOptions<AccessPlanOptions>()
            .Configure<Microsoft.Extensions.Configuration.IConfiguration>((o, cfg) =>
                Microsoft.Extensions.Configuration.ConfigurationBinder.Bind(cfg.GetSection(AccessPlanOptions.SectionName), o))
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.AddSingleton<Microsoft.Extensions.Options.IValidateOptions<AccessPlanOptions>, AccessPlanOptionsValidator>();
        services.AddAutherisGovernancePlans();

        return services;
    }
}
