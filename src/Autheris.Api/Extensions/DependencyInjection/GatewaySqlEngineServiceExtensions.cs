namespace Autheris.Api.Extensions.DependencyInjection;

using System;
using System.Net.Http;
using Autheris.Api.Configuration.Validation;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Endpoints.Interfaces;
using Autheris.Application.Sql.Endpoints.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Plugins;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;

public static class GatewaySqlEngineServiceExtensions
{
    public static IServiceCollection AddAutherisSqlEngine(
        this IServiceCollection services,
        GatewayOptions gatewayOptions)
    {
        // SC-04: invalid cache bounds stop the start (the same check also runs as GatewayOptions validation).
        TrinoSqlEngine.Parsing.AntlrCacheGenerations.Shared.Configure(SqlParserCacheOptionsValidator.ToEngineOptions(gatewayOptions.SqlParserCache));

        // HTTP & Plugin Data Sources
#pragma warning disable CA5359 // Intentionally allowed via danger_allow_untrusted_certificates for Getting Started / Dev
        if (gatewayOptions.AreUntrustedCertificatesAllowed)
        {
            services.ConfigureHttpClientDefaults(builder =>
            {
                builder.ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
                });
            });
        }

        services.AddHttpClient(DeclarativeHttpDataSourceExecutor.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(sp => SecureOutboundHttp.CreatePrimaryHandler(sp, "DeclarativeHttp"))
            // SEC I-1: same URL/address decision as every other integration client (also used by plugins).
            .AddHttpMessageHandler(sp => SsrfProtectionHandler.Create(sp, "DeclarativeHttp"))
            // F-GOV-14: an upstream body above the per-table staging cap aborts while it is read.
            // CR-09: configured by DataSources:Http:MaxResponseBytes (global to every user of this client).
            .AddHttpMessageHandler(sp => new ResponseSizeLimitingHandler(
                sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value.DataSources?.Http?.MaxResponseBytes is > 0 and var cap
                    ? cap
                    : new HttpDataSourceOptions().MaxResponseBytes));

        services.AddHttpClient(HttpOAuth2TokenProvider.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(sp => SecureOutboundHttp.CreatePrimaryHandler(sp, EgressIntegrations.OAuth2TokenEndpoints))
            .AddHttpMessageHandler(sp => SsrfProtectionHandler.Create(sp, EgressIntegrations.OAuth2TokenEndpoints))
            .AddHttpMessageHandler(_ => new ResponseSizeLimitingHandler(64 * 1024));
        services.TryAddSingleton<IHttpOAuth2TokenProvider, HttpOAuth2TokenProvider>();
#pragma warning restore CA5359

        services.AddSingleton<IPluginManager, PluginManager>();
        // SQL table reads run through the governed pipeline (planner + IGovernedSqlExecutionService). Scoped, because the
        // execution service is; it is resolved lazily to keep the FederatedStagingService -> IEnumerable<IDataSourceExecutor> ->
        // IGovernedSqlExecutionService -> IFederatedQueryExecutionService cycle out of the constructor graph.
        services.TryAddSingleton<Autheris.Application.DataSources.Interfaces.IGovernedTableReadPlanner, Autheris.Application.DataSources.Services.GovernedTableReadPlanner>();
        services.AddScoped<SqlTableReadExecutor>(sp => new SqlTableReadExecutor(
            sp.GetRequiredService<Autheris.Application.DataSources.Interfaces.IGovernedTableReadPlanner>(),
            () => sp.GetRequiredService<IGovernedSqlExecutionService>(),
            sp.GetService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>(),
            sp.GetService<Autheris.Application.DataSources.IIngressTransportContext>()));
        services.AddScoped<IDataSourceExecutor>(sp => sp.GetRequiredService<SqlTableReadExecutor>());
        services.AddSingleton<IDataSourceExecutor, DeclarativeHttpDataSourceExecutor>();
        services.AddSingleton<IDataSourceExecutor, PluginHttpDataSourceExecutor>();
        services.AddSingleton<ISqlEngine, FastSqlEngine>();
        services.AddSingleton<ISqlSecurityValidator, DefaultSqlSecurityValidator>();
        // One Stage-1 analysis per distinct client statement for the whole process (the rewriter is scoped; its cache is not).
        services.AddSingleton<SqlStage1AnalysisCache>();
        // L-A1: one key resolution for the process (singleton), shared by the governed and the federated executors.
        services.AddSingleton<CompiledSqlAuditDigester>();
        services.AddSingleton<Autheris.Application.Sql.Tree.TreeStatementSubstrate>();
        services.AddSingleton<Autheris.Application.Sql.Paging.IWebSqlPageTokenCodec, Autheris.Application.Sql.Paging.WebSqlPageTokenCodec>();
        // Off by default (WebSql:ResultCacheMaxMegabytes = 0); without the epoch services the cache never serves a result.
        services.AddSingleton<Autheris.Application.Sql.ResultCache.IWebSqlResultCache, Autheris.Application.Sql.ResultCache.WebSqlResultCache>();
        // Issue #1172: Governed WebSQL result materialization in DuckDB (reuses per-source ResultCacheTtlSeconds opt-in).
        services.AddSingleton<Autheris.Application.Sql.Materialization.WebSqlMaterializationHandleCodec>();
        services.AddSingleton<Autheris.Application.Sql.Materialization.WebSqlMaterializationStore>();
        services.AddScoped<Autheris.Application.Sql.Materialization.IWebSqlMaterializationService, Autheris.Application.Sql.Materialization.WebSqlMaterializationService>();
        services.AddScoped<GovernedSqlRewriteDependencies>();
        // #1860: one process-wide budget for the result bytes buffered and streamed by in-flight requests (gauge and rejection counter).
        services.TryAddSingleton<Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget>();
        services.AddScoped<GovernedSqlExecutionDependencies>();
        GatewaySecurityServiceExtensions.TryAddHitLStepUpServices(services);
        services.TryAddSingleton<Autheris.Application.Policy.WriteGrants.IWriteBudgetStore, Autheris.Infrastructure.RateLimiting.InMemoryWriteBudgetStore>();
        // R-4: the federated executor is resolved on first cross-source use (breaks the construction cycle without a service locator).
        services.AddScoped(sp => new Lazy<IFederatedQueryExecutionService>(() => sp.GetRequiredService<IFederatedQueryExecutionService>()));
        services.AddScoped<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService, Autheris.Application.Sql.Functions.WebSqlFunctionReferenceService>();
        services.AddScoped(sp => new Lazy<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService>(() => sp.GetRequiredService<Autheris.Application.Sql.Functions.IWebSqlFunctionReferenceService>()));
        services.AddScoped<IGovernedSqlExecutionService, GovernedSqlExecutionService>();
        if (gatewayOptions.WebSql.Enabled)
        {
            // L-2: an unusable audit digest key stops the start outside Development and Test.
            services.AddHostedService<AuditKeyStartupCheck>();
            // the start lists the tables that the governed pipeline denies (ids only).
            services.AddHostedService<DeniedTablesStartupReporter>();
        }
        services.AddSingleton<IWebSqlStatementManager, WebSqlStatementManager>(sp =>
        {
            var opts = sp.GetService<IOptions<GatewayOptions>>();
            var webSqlOpt = opts?.Value?.WebSql;
            var retention = webSqlOpt != null && webSqlOpt.StatementRetentionMinutes > 0
                ? TimeSpan.FromMinutes(webSqlOpt.StatementRetentionMinutes)
                : TimeSpan.FromMinutes(5);
            var clusterStore = sp.GetService<Autheris.Application.State.IDistributedClusterStateProvider>() is { } clusterState
                ? new Autheris.Application.Sql.Services.WebSqlStatementClusterStore(
                    clusterState,
                    retention,
                    sp.GetService<ILogger<Autheris.Application.Sql.Services.WebSqlStatementClusterStore>>()
                        ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Application.Sql.Services.WebSqlStatementClusterStore>.Instance,
                    sp.GetService<TimeProvider>())
                : null;
            return new WebSqlStatementManager(
                sp.GetRequiredService<IServiceScopeFactory>(),
                sp.GetService<ILogger<WebSqlStatementManager>>(),
                opts,
                servicePresence: sp.GetService<IServiceProviderIsService>(),
                clusterStore: clusterStore);
        });
        services.AddSingleton<ISqlEndpointRegistry, InMemorySqlEndpointRegistry>();
        services.AddSingleton<SqlEndpointLoader>();
        services.AddScoped<ISqlEndpointExecutionService, SqlEndpointExecutionService>();

        // WebSQL Federation & Cross-Source Joins (Plan 7)
        services.AddSingleton<CrossSourceQueryRouter>();
        services.AddSingleton<ICrossSourceQueryRouter>(sp => sp.GetRequiredService<CrossSourceQueryRouter>());
        services.AddSingleton<CrossSourcePlanner>();
        services.AddSingleton<ICrossSourcePlanner>(sp => sp.GetRequiredService<CrossSourcePlanner>());
        services.AddScoped<Autheris.Application.Olap.IFederatedStagingService, Autheris.Application.Olap.FederatedStagingService>();
        services.AddScoped<Autheris.Application.Olap.IOlapStagingService, Autheris.Application.Olap.OlapStagingService>();
        services.AddSingleton<Autheris.Application.Olap.IOlapRequestLimiter, Autheris.Application.Olap.OlapRequestLimiter>();
        services.AddSingleton<Autheris.Application.Federation.IFederationGate, Autheris.Application.Federation.FederationGate>();
        services.AddScoped<IFederatedQueryExecutionService, FederatedDuckDbExecutionService>();
        services.AddScoped<Autheris.Application.Products.IProductDefinerExecutor>(
            sp => (Autheris.Application.Products.IProductDefinerExecutor)sp.GetRequiredService<IFederatedQueryExecutionService>());

        // F-SQL-02: governed stored procedure endpoints (SQL Server, read-only in phase 1). with the kill switch off
        // (default) no procedure service exists at all; consumers take them as optional and see null.
        if (gatewayOptions.SqlEndpoints.Procedures.Enabled)
        {
            services.AddSingleton<IProcedureRegistry, InMemoryProcedureRegistry>();
            services.AddSingleton<ProcedureDefinitionLoader>();
            services.AddSingleton<ProcedureConnectionProvider>();
            services.AddSingleton<IProcedureInvoker, ProcedureInvoker>();
            services.AddSingleton<IProcedureRowScopeResolver, SqlProcedureRowScopeResolver>();
            services.AddSingleton<ProcedureDenialAuditLimiter>();
            services.AddScoped<IProcedureExecutionService, GovernedProcedureExecutionService>();
            services.AddScoped<IProcedureCatalog, ProcedureCatalog>();
            services.AddHostedService<ProcedureRegistrationService>();
        }

        return services;
    }
}
