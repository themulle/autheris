using System;
using Autheris.Api.Configuration;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Api.Extensions;

/// <summary>Inputs of <see cref="GatewayCompositionExtensions.AddAutherisGateway(WebApplicationBuilder, GatewayCompositionOptions?)"/>.</summary>
public sealed class GatewayCompositionOptions
{
    /// <summary>
    /// Logger factory for the module loader while the container does not exist yet. The caller owns and disposes it; without one the
    /// module loader logs nothing.
    /// </summary>
    public ILoggerFactory? BootstrapLoggerFactory { get; init; }
}

/// <summary>The values the composition root needs after the services are registered (pipeline, endpoints, startup log).</summary>
public sealed record GatewayComposition(GatewayOptions Options, DevConfigurationReport DevReport);

/// <summary>
/// The single composition entry point of the gateway. <c>Program</c> and every host-shaped test (DI snapshot, scope validation,
/// endpoint inventory) call it, so they certify the same service graph: configuration guards, options, infrastructure,
/// authentication, GraphQL, async jobs and modules, in this order. Configuration and environment are required.
/// </summary>
public static class GatewayCompositionExtensions
{
    public static GatewayComposition AddAutherisGateway(this WebApplicationBuilder builder, GatewayCompositionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.Services.AddAutherisGateway(builder.Configuration, builder.Environment, options);
    }

    public static GatewayComposition AddAutherisGateway(
        this IServiceCollection services,
        ConfigurationManager configuration,
        IHostEnvironment environment,
        GatewayCompositionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        // resolve Gateway:Dev (preset defaults, legacy aliases, persistence) before the options are bound
        LegacySwitchGuard.ThrowIfLegacyKeysSet(configuration);
        SerilogSectionGuard.ThrowIfConfigured(configuration);
        var devReport = DevConfiguration.Apply(configuration, environment);
        // fail closed on an unsupported governance provider; sees the effective configuration (env/CLI/appsettings/dev), no exemption.
        GovernanceProviderGuard.ThrowIfUnsupported(configuration, environment);
        UnknownGatewayKeyGuard.ThrowIfUnknownKeys(configuration);

        // a WebApplicationBuilder registers the configuration already; a bare service collection gets the same instance.
        services.TryAddSingleton<IConfiguration>(configuration);
        services.AddSingleton(devReport);

        services.AddGatewayTelemetry(configuration);
        services.AddDataSourceHierarchicalConfiguration(configuration);
        var gatewayOptions = services.AddGatewayOptions(configuration, environment);
        services.AddGatewayInfrastructure(gatewayOptions, environment, configuration);
        services.AddGatewayAuth(gatewayOptions, environment, configuration);
        // one switch for all sample content (demo catalog, finance/hr GraphQL types, demo MCP tools, golden queries)
        var demoDataEnabled = DemoDataSwitch.Resolve(gatewayOptions, environment.EnvironmentName);
        services.AddSingleton<IDemoDataSwitch>(new DemoDataSwitch(demoDataEnabled));
        services.AddGatewayGraphQL(gatewayOptions);
        services.AddAsyncJobsAndDatasourceTesting(configuration);
        services.AddGatewayModules(configuration, environment, gatewayOptions, options?.BootstrapLoggerFactory);

        return new GatewayComposition(gatewayOptions, devReport);
    }
}
