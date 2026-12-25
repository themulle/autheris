using System;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.ComponentModel.DataAnnotations;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Federation;
using Autheris.GraphQL.Types;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Idempotency;
using Autheris.Infrastructure.Messaging;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.RateLimiting;
using Autheris.Infrastructure.Security;
using Autheris.Api.Security;
using Autheris.Application.Plugins;
using Autheris.Application.Governance;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Lineage;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Runtime.ResourceGroups;
using Autheris.Application.Observability;
using Autheris.Application.OData.Interfaces;
using Autheris.Application.OData.Services;
using Autheris.Infrastructure.Lineage;
using Autheris.Infrastructure.Plugins;
using Autheris.Domain.Diagnostics;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Infrastructure.Serialization;
using Autheris.Application.State.Caching.Services;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Infrastructure.Streaming;
using Autheris.GraphQL.Subscriptions;
using Autheris.Application.Extensibility;
using Autheris.Application.Extensibility.Interceptors;
using Autheris.Application.Sql;
using Autheris.Application.Common.Serialization;
using System.Net.Http;
using Microsoft.Extensions.Logging;
using OpenTelemetry.Trace;
using OpenTelemetry.Metrics;
using StackExchange.Redis;
using HotChocolate.Execution.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Autheris.Api.Configuration.Validation;

namespace Autheris.Api.Extensions;

public static partial class GatewayServiceCollectionExtensions
{
    public static OptionsBuilder<TOptions> AddGatewaySection<TOptions>(
        this IServiceCollection services,
        IConfiguration configuration,
        string sectionPath)
        where TOptions : class
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionPath);

        return services.AddOptions<TOptions>()
            .Bind(configuration.GetSection(sectionPath))
            .ValidateDataAnnotations()
            .ValidateOnStart();
    }

    public static OptionsBuilder<TOptions> AddGatewaySection<TOptions>(
        this IServiceCollection services,
        string sectionPath)
        where TOptions : class
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(sectionPath);

        return services.AddOptions<TOptions>()
            .BindConfiguration(sectionPath)
            .ValidateDataAnnotations()
            .ValidateOnStart();
    }

    /// <summary>
    /// Registers <c>IOptions&lt;TSection&gt;</c> as a view of one section of the bound <see cref="GatewayOptions"/> (the same instance,
    /// after binding, post-configuration and validation), so a consumer depends on its section instead of the whole tree.
    /// </summary>
    internal static IServiceCollection AddGatewaySectionView<TSection>(this IServiceCollection services, Func<GatewayOptions, TSection> select)
        where TSection : class
    {
        services.TryAddSingleton<IOptions<TSection>>(sp =>
            Microsoft.Extensions.Options.Options.Create(select(sp.GetRequiredService<IOptions<GatewayOptions>>().Value)));
        return services;
    }

    /// <summary>
    /// A dbt database without an explicit <c>Gateway:WebSql:DataSourceMappings</c> entry takes the connection of its
    /// <c>Gateway:Dbt:DatabaseMappings</c> entry (an explicit entry always wins); each derived entry is logged once at Information
    /// (names only, never a connection string).
    /// </summary>
    internal static void LogDerivedDbtDataSourceMappings(GatewayOptions options, IServiceProvider services)
    {
        var derived = Autheris.Application.Sql.Services.SqlDataSourceResolver.ApplyDbtDataSourceMappings(options);
        if (derived.Count == 0)
        {
            return;
        }

        ILogger logger = services.GetService<ILoggerFactory>()?.CreateLogger("Autheris.Startup.DataSourceMappings")
            ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        foreach (var (database, connection) in derived)
        {
            logger.LogInformation(
                "Gateway:WebSql:DataSourceMappings:{Database} is derived from Gateway:Dbt:DatabaseMappings and resolves to connection '{Connection}'. Set the WebSQL entry explicitly to override it.",
                database,
                connection);
        }
    }

    internal static GatewayOptions BindGatewayOptions(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var options = new GatewayOptions();
        configuration.GetSection(GatewaySections.Root).Bind(options);
        return options;
    }

    public static GatewayOptions AddGatewayOptions(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        Microsoft.Extensions.Logging.ILogger? startupLogger = null)
    {
        Autheris.Api.Extensions.DependencyInjection.CdcWebhookStoreFeature.Capture(services, configuration);
        Autheris.Api.Extensions.DependencyInjection.GatewayStartupWarmupServiceExtensions.CaptureColdPathTiming(services, configuration);

        services.TryAddSingleton<IHostEnvironment>(environment);
        services.TryAddSingleton<IFileSystemProbe>(PhysicalFileSystemProbe.Instance);

        var gatewayOptions = BindGatewayOptions(configuration);
        Autheris.Application.Sql.Services.SqlDataSourceResolver.ApplyDbtDataSourceMappings(gatewayOptions);

        services.AddOptions<GatewayOptions>()
            .Configure(opts => configuration.GetSection(GatewaySections.Root).Bind(opts))
            .PostConfigure<IServiceProvider>(LogDerivedDbtDataSourceMappings)
            .ValidateDataAnnotations()
            .ValidateOnStart();
        // section views of the bound and validated GatewayOptions: consumers inject only the section they read
        services.AddGatewaySectionView(static options => options.Caching);

        services.AddSingleton<IValidateOptions<GatewayOptions>, GatewayCoreOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, GraphQLAggregationOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, GatewaySecurityOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, GatewayStorageOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, GatewayResilienceOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, CdcStreamOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, SqlParserCacheOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, WebSqlDmlOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, WebSqlCostConsistencyOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>, WebSqlResultCacheOptionsValidator>();
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new CrossSourceOptionsValidator(
                configuration,
                sp.GetService<Microsoft.Extensions.Logging.ILogger<CrossSourceOptionsValidator>>()));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new DuckDbOlapOptionsValidator(
                environment,
                sp.GetService<Microsoft.Extensions.Logging.ILogger<DuckDbOlapOptionsValidator>>()));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(_ => new ReadPathSwitchOptionsValidator(configuration));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new AuthenticationModeOptionsValidator(
                environment,
                sp.GetService<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>(),
                sp.GetService<Microsoft.Extensions.Logging.ILogger<AuthenticationModeOptionsValidator>>()));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new BulkStreamSigningKeyOptionsValidator(
                environment,
                sp.GetService<Microsoft.Extensions.Logging.ILogger<BulkStreamSigningKeyOptionsValidator>>()));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new CoLocationOptionsValidator(
                configuration,
                sp.GetService<Microsoft.Extensions.Logging.ILogger<CoLocationOptionsValidator>>()));
        services.AddSingleton<IValidateOptions<GatewayOptions>>(sp =>
            new Autheris.Api.Extensions.DependencyInjection.GatewayEmptyListConfigurationValidator(
                configuration,
                sp.GetService<Microsoft.Extensions.Logging.ILogger<Autheris.Api.Extensions.DependencyInjection.GatewayEmptyListConfigurationValidator>>()));

        Autheris.Api.Extensions.DependencyInjection.GatewayStartupValidator.ValidateSqlRewriterEngine(configuration);
        Autheris.Api.Extensions.DependencyInjection.GatewayStartupValidator.ValidateRemovedWebSqlSettings(configuration);
        // FU-03: the telemetry section is outside GatewayOptions; bind it here so the startup report can list insecure OTLP transport.
        ValidateGatewayOptions(
            gatewayOptions,
            environment,
            configuration.GetSection(Autheris.Domain.Options.Observability.TelemetryOptions.SectionName).Get<Autheris.Domain.Options.Observability.TelemetryOptions>(),
            startupLogger);

        services.Configure<HostOptions>(o =>
        {
            var drainBuffer = gatewayOptions.HighAvailability.DrainDelaySeconds + gatewayOptions.HighAvailability.ShutdownTimeoutSeconds + 5;
            o.ShutdownTimeout = TimeSpan.FromSeconds(Math.Min(drainBuffer, gatewayOptions.HighAvailability.TerminationGracePeriodSeconds));
        });

        services.Configure<ForwardedHeadersOptions>(options =>
        {
            options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;

            if (gatewayOptions.ReverseProxy.Enabled)
            {
                // Preserve safe loopback defaults against spoofing
                options.KnownProxies.Add(System.Net.IPAddress.Loopback);
                options.KnownProxies.Add(System.Net.IPAddress.IPv6Loopback);

                foreach (var netStr in gatewayOptions.ReverseProxy.GetEffectiveKnownNetworks())
                {
                    if (System.Net.IPNetwork.TryParse(netStr, out var network))
                    {
                        options.KnownIPNetworks.Add(network);
                    }
                }

                foreach (var proxyStr in gatewayOptions.ReverseProxy.KnownProxies)
                {
                    if (System.Net.IPAddress.TryParse(proxyStr, out var ip))
                    {
                        options.KnownProxies.Add(ip);
                    }
                }
            }
            else
            {
                options.KnownIPNetworks.Clear();
                options.KnownProxies.Clear();
            }
        });

        return gatewayOptions;
    }
}
