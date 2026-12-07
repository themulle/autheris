namespace Autheris.Tests.Unit.DependencyInjection;

using Autheris.Api.Configuration;
using Autheris.Api.Extensions;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Caching.TableCache;
using Autheris.Tests.Common;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// The real host registers <c>IConfiguration</c> through a factory: the table cache and with it the data product loading must follow
/// the explicit configuration argument, and stay off (fail-closed) when no configuration is reachable.
/// </summary>
public sealed class GatewayInfrastructureTableCacheWiringTests
{
    private static ConfigurationManager Config(params (string Key, string? Value)[] values)
    {
        var configuration = new ConfigurationManager();
        configuration.AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)));
        return configuration;
    }

    private static ServiceCollection Compose(Action<ServiceCollection> registerConfiguration, IConfiguration? explicitConfiguration, IConfiguration optionsSource)
    {
        var environment = new TestHostEnvironment("Development") { ContentRootPath = Path.GetTempPath() };
        var services = new ServiceCollection();
        registerConfiguration(services);
        var gatewayOptions = services.AddGatewayOptions(optionsSource, environment);
        services.AddGatewayInfrastructure(gatewayOptions, environment, explicitConfiguration);
        return services;
    }

    private static bool Has<T>(IServiceCollection services) => services.Any(d => d.ServiceType == typeof(T));

    private static bool HasProductLoading(IServiceCollection services) =>
        Has<ProductLoadService>(services) && Has<IProductResultRouter>(services) && Has<ITableCacheStore>(services);

    [Fact]
    public void FactoryRegisteredConfiguration_WithExplicitConfiguration_RegistersTableCacheAndProductLoading()
    {
        var cfg = Config(("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(_ => cfg), cfg, cfg);

        HasProductLoading(services).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FactoryRegisteredConfiguration_WithoutExplicitConfiguration_LeavesTableCacheOff()
    {
        var cfg = Config(("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(_ => cfg), null, cfg);

        Has<ProductLoadService>(services).ShouldBeFalse();
        Has<IProductResultRouter>(services).ShouldBeFalse();
        Has<ITableCacheStore>(services).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(null)]
    [InlineData("false")]
    [InlineData("missing")]
    public void ExplicitConfiguration_CacheDisabledOrAbsent_RegistersNoProductLoading(string? value)
    {
        var cfg = value == "missing" ? Config() : Config(("Gateway:TableCache:Enabled", value), ("Gateway:TableCache:DefaultStorageTier", "Memory"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(_ => cfg), cfg, cfg);

        Has<ProductLoadService>(services).ShouldBeFalse();
        Has<IProductResultRouter>(services).ShouldBeFalse();
        Has<ITableCacheStore>(services).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ExplicitConfiguration_UnparsableEnabled_ThrowsAtRegistration()
    {
        var cfg = Config(("Gateway:TableCache:Enabled", "not-a-bool"));

        Should.Throw<InvalidOperationException>(() => Compose(s => s.AddSingleton<IConfiguration>(_ => cfg), cfg, cfg));
    }

    [Fact]
    public void InstanceRegisteredConfiguration_LegacyFallback_StillRegisters()
    {
        var cfg = Config(("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(cfg), null, cfg);

        HasProductLoading(services).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ExplicitConfiguration_TakesPrecedenceOverImplementationInstance()
    {
        var instance = Config(("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));
        var explicitOff = Config(("Gateway:TableCache:Enabled", "false"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(instance), explicitOff, instance);

        Has<ProductLoadService>(services).ShouldBeFalse();
        Has<ITableCacheStore>(services).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ExplicitConfiguration_NeverInvokesConfigurationFactory()
    {
        var cfg = Config(("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));
        var factoryCalls = 0;

        var services = Compose(s => s.AddSingleton<IConfiguration>(_ => { factoryCalls++; return cfg; }), cfg, cfg);

        factoryCalls.ShouldBe(0);
        HasProductLoading(services).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CdcWebhooksDisabled_WithExplicitConfiguration_StaysDisabled()
    {
        var cfg = Config(("Gateway:Events:CdcWebhooks:Enabled", "false"), ("Gateway:TableCache:Enabled", "true"), ("Gateway:TableCache:DefaultStorageTier", "Memory"));

        var services = Compose(s => s.AddSingleton<IConfiguration>(_ => cfg), cfg, cfg);

        CdcWebhookStoreFeature.IsEnabled(services).ShouldBeFalse();
        Has<ICloudEventSubscriptionStore>(services).ShouldBeFalse();
    }
}
