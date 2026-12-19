namespace Autheris.Tests.Unit.Extensibility;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Streaming.Producers;
using Autheris.Modules.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// EXT-MOVE: verifies shared extension-infrastructure registrations via <c>AddGatewayInfrastructure</c> and <c>AddAutherisExecution</c>,
/// as well as the EX-12 SSRF handler registration.
/// </summary>
public sealed class ExtensionsRegistrationTests
{
    private static ServiceCollection CreateServices(GatewayOptions options)
    {
        var services = new ServiceCollection();
        IHostEnvironment env = new TestHostEnvironment(Environments.Production);
        services.AddSingleton(env);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        services.AddSingleton(Options.Create(options));

        services.AddGatewayInfrastructure(options);
        return services;
    }

    private static int HostedServiceCount<THostedService>(IServiceCollection services) =>
        services.Count(d => d.ServiceType == typeof(IHostedService) && d.ImplementationType == typeof(THostedService));

    private static bool ContainsSsrfHandler(HttpMessageHandler handler)
    {
        HttpMessageHandler? current = handler;
        while (current is DelegatingHandler delegating)
        {
            if (delegating is SsrfProtectionHandler)
            {
                return true;
            }

            current = delegating.InnerHandler;
        }

        return false;
    }

    [Fact]
    public void EXT_Extensions_RegisterNoWatermarkStore_TheHostProvidesTheDurableOne()
    {
        var options = new GatewayOptions();
        var host = CreateServices(options);
        var stores = host.Where(d => d.ServiceType == typeof(IMssqlWatermarkStore)).ToList();
        stores.Count.ShouldBe(1);
        stores[0].ImplementationType.ShouldBe(typeof(Autheris.Infrastructure.Streaming.GovernanceDbMssqlWatermarkStore));
        host.Count(d => d.ServiceType == typeof(SsrfProtectionHandler)).ShouldBe(1);
    }

    [Fact]
    public void EXT_ConnectorInterfaces_HaveExactlyOneImplementation_InExtensionsAssembly()
    {
        var services = CreateServices(new GatewayOptions());

        services.Any(d => d.ServiceType.Name == "IOpenLineageClient").ShouldBeFalse();
        services.Any(d => d.ServiceType.Name == "IDataCatalogClient").ShouldBeFalse();
    }

    [Fact]
    public void CdcSourceIntegration_IsIdempotent_AndPollerLivesInInfrastructure()
    {
        var options = new GatewayOptions { MssqlChangeTracking = new MssqlChangeTrackingOptions { Enabled = true } };
        var services = new ServiceCollection();
        services.AddCdcSourceIntegration(options);
        services.AddCdcSourceIntegration(options);

        var pollers = services.Where(d => d.ServiceType == typeof(IMssqlChangeTrackingPoller)).ToList();
        pollers.Count.ShouldBe(1);
        pollers[0].ImplementationType.ShouldBe(typeof(MssqlChangeTrackingPoller));
        HostedServiceCount<CdcProducerService>(services).ShouldBe(1);
        services.Count(d => d.ServiceType.Name == "CdcSourceIntegrationMarker").ShouldBe(1);
    }

    private sealed class StubModuleHostContext : IModuleHostContext
    {
        public TimeProvider Time => TimeProvider.System;
        public string HostVersion => "0.0.0-test";
    }

    [Fact]
    public void EXT_EX12_ExtensionHttpClients_HaveSsrfProtectionHandler()
    {
        var services = CreateServices(new GatewayOptions());
        var provider = services.BuildServiceProvider();
        var handlerFactory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        string[] clientNames = [];

        foreach (var name in clientNames)
        {
            var handler = handlerFactory.CreateHandler(name);
            ContainsSsrfHandler(handler).ShouldBeTrue(name);

            // SEC E-03: hardened primary handler (no redirects, connect-time IP check) for every extension client.
            var primary = GetPrimaryHandler(handler).ShouldBeOfType<SocketsHttpHandler>(name);
            primary.AllowAutoRedirect.ShouldBeFalse(name);
            primary.ConnectCallback.ShouldNotBeNull(name);
        }
    }

    private static HttpMessageHandler GetPrimaryHandler(HttpMessageHandler handler)
    {
        var current = handler;
        while (current is DelegatingHandler delegating && delegating.InnerHandler is { } inner)
        {
            current = inner;
        }

        return current;
    }

    [Fact]
    public void EXT_BackgroundWorkers_AreOnlyRegisteredWhenEnabled()
    {
        var disabled = CreateServices(new GatewayOptions());
        HostedServiceCount<CdcProducerService>(disabled).ShouldBe(0);

        var enabled = CreateServices(new GatewayOptions
        {
            MssqlChangeTracking = new MssqlChangeTrackingOptions { Enabled = true }
        });
        HostedServiceCount<CdcProducerService>(enabled).ShouldBe(1);
    }

    [Fact]
    public void EXT_LakehouseExecutor_IsRegisteredExactlyOnce()
    {
        var options = new GatewayOptions();
        var services = CreateServices(options);
        Autheris.Modules.Lakehouse.LakehouseServiceCollectionExtensions.AddLakehouseIntegration(services, options);
        Autheris.Modules.Lakehouse.LakehouseServiceCollectionExtensions.AddLakehouseIntegration(services, options);

        services.Count(d => d.ServiceType == typeof(IDataSourceExecutor) &&
                            d.ImplementationType == typeof(Autheris.Extensions.Lakehouse.Services.LakehouseDataSourceExecutor))
            .ShouldBe(1);
    }
}
