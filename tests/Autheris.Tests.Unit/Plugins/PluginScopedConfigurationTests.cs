namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Plugins;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1935: settings, scoped secrets and per-plugin configuration of HTTP plugins.</summary>
public sealed class PluginScopedConfigurationTests
{
    private const string Ref = "datasource:weather:_plugin:weather:apikey";
    private static readonly TableIdentifier TableId = new("weather", "ext", "forecast");

    private static TableMetadata Table(
        IReadOnlyDictionary<string, string>? secrets = null,
        IReadOnlyDictionary<string, string>? settings = null,
        string? gitSource = "weather") => new()
    {
        Identifier = TableId,
        Table = new Table
        {
            DataSourceType = DataSourceType.HttpPlugin,
            PluginName = "Recorder",
            SourceMeta = gitSource is null
                ? null
                : new Dictionary<string, string>
                {
                    [HttpApiSyncService.ManagedByMetaKey] = HttpApiSyncService.ManagedByMetaValue,
                    [HttpApiSyncService.ApiSourceMetaKey] = gitSource
                },
            HttpEndpoint = new HttpEndpointDescriptor
            {
                Name = "Recorder",
                PluginSettings = settings,
                PluginSecretRefs = secrets
            }
        },
        Columns = [new TableColumn { ColumnName = "city", DataType = "string" }]
    };

    private static IKeyVaultSecretProvider Provider(string secretRef = Ref, string value = "s3cr3t-value\n")
    {
        var provider = Substitute.For<IKeyVaultSecretProvider>();
        provider.GetSecretBytes(Arg.Any<string>()).Returns(call => string.Equals(call.Arg<string>(), secretRef, StringComparison.Ordinal)
            ? Encoding.UTF8.GetBytes(value)
            : throw new KeyNotFoundException("datasource secret not found"));
        return provider;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Secrets_ResolveOnlyDeclaredNames_InTheTablesOwnNamespace()
    {
        var provider = Provider();
        var secrets = ScopedPluginSecrets.For(Table(new Dictionary<string, string> { ["apiKey"] = Ref }), provider);

        secrets.Names.ShouldBe(["apiKey"]);
        secrets.Contains("APIKEY").ShouldBeTrue();
        secrets.Get("apiKey").ShouldBe("s3cr3t-value");
        var undeclared = Should.Throw<PluginSecretUnavailableException>(() => secrets.Get("other"));
        undeclared.Message.ShouldContain("other");
        secrets.TryGet("other", out _).ShouldBeFalse();
        provider.Received(1).GetSecretBytes(Arg.Any<string>());
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("datasource:weather:_gitsync:weather:apikey")]
    [InlineData("datasource:weather:_plugin:other:apikey")]
    [InlineData("datasource:acme:_plugin:weather:apikey")]
    [InlineData("datasource:weather:weather:auth_secret")]
    [InlineData("Gateway:GovernanceDb:AuditHmacKey")]
    public void Secrets_TamperedRefOutsideTheTablesNamespace_NeverReachesTheProvider(string tampered)
    {
        var provider = Provider(tampered);
        var secrets = ScopedPluginSecrets.For(Table(new Dictionary<string, string> { ["apiKey"] = tampered }), provider);

        var ex = Should.Throw<PluginSecretUnavailableException>(() => secrets.Get("apiKey"));

        ex.Message.ShouldNotContain(tampered);
        provider.DidNotReceive().GetSecretBytes(Arg.Any<string>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Secrets_ServerManagedRefOfTheTablesOwnSource_Resolves_OtherSourcesDoNot()
    {
        const string stored = "datasource:weather:_pluginstore:weather:token";
        const string foreign = "datasource:weather:_pluginstore:other:token";
        var provider = Provider(stored, "stored-value");
        var secrets = ScopedPluginSecrets.For(Table(new Dictionary<string, string> { ["token"] = stored, ["foreign"] = foreign }), provider);

        secrets.Get("token").ShouldBe("stored-value");
        Should.Throw<PluginSecretUnavailableException>(() => secrets.Get("foreign"));
        provider.Received(1).GetSecretBytes(Arg.Any<string>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Secrets_OfATableThatIsNotGitManaged_NeverResolve()
    {
        var provider = Provider();
        var secrets = ScopedPluginSecrets.For(Table(new Dictionary<string, string> { ["apiKey"] = Ref }, gitSource: null), provider);

        Should.Throw<PluginSecretUnavailableException>(() => secrets.Get("apiKey"));
        provider.DidNotReceive().GetSecretBytes(Arg.Any<string>());
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Secrets_MissingSecret_FailsClosed_WithoutTheProviderMessageOrTheRef()
    {
        var provider = Substitute.For<IKeyVaultSecretProvider>();
        provider.GetSecretBytes(Arg.Any<string>()).Returns(_ => throw new InvalidOperationException("detail /run/secrets/x"));
        var secrets = ScopedPluginSecrets.For(Table(new Dictionary<string, string> { ["apiKey"] = Ref }), provider);

        var ex = Should.Throw<PluginSecretUnavailableException>(() => secrets.GetBytes("apiKey"));

        ex.Message.ShouldNotContain(Ref);
        ex.Message.ShouldNotContain("/run/secrets");
        ex.InnerException.ShouldBeNull();
        secrets.ToString().ShouldBe("PluginSecrets { Count = 1 }");
    }

    [Fact]
    public void Secrets_NoneDeclared_IsTheEmptyAccessor()
    {
        ScopedPluginSecrets.For(Table(), Provider()).ShouldBeSameAs(PluginSecrets.None);
        Should.Throw<PluginSecretUnavailableException>(() => PluginSecrets.None.Get("apiKey"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Executor_HandsSettingsAndSecrets_AndAMissingSecretAnswersAFixed502_WithoutTheValue()
    {
        var plugin = new SecretReadingPlugin();
        var manager = Substitute.For<IPluginManager>();
        manager.GetPlugin("Recorder").Returns(plugin);
        var logger = new CapturingLogger();
        var executor = new PluginHttpDataSourceExecutor(manager, Substitute.For<IHttpClientFactory>(), Provider(), logger);
        var decision = TableAccessDecision.Allowed(TableId, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);
        var table = Table(new Dictionary<string, string> { ["apiKey"] = Ref }, new Dictionary<string, string> { ["baseUrl"] = "https://a.example" });

        await executor.ExecuteAsync(new DataSourceExecutionContext("weather", table, new ClaimsPrincipal(), decision, new Dictionary<string, object?>(), []));
        plugin.Settings!["BASEURL"].ShouldBe("https://a.example");
        plugin.Secret.ShouldBe("s3cr3t-value");
        plugin.ContextText!.ShouldNotContain("s3cr3t");

        plugin.Name_ = "missing";
        var ex = await Should.ThrowAsync<HttpUpstreamException>(() =>
            executor.ExecuteAsync(new DataSourceExecutionContext("weather", table, new ClaimsPrincipal(), decision, new Dictionary<string, object?>(), [])));
        ex.Message.ShouldNotContain("s3cr3t");
        logger.Text.ShouldNotContain("s3cr3t");
        logger.Text.ShouldNotContain(Ref);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Activator_ByDefault_GivesOnlyThePluginsOwnSection_AndNoHostServices()
    {
        var host = HostServices(new Dictionary<string, string?>
        {
            ["Gateway:GovernanceDb:ConnectionString"] = "Server=db;Password=host-secret",
            ["Gateway:Plugins:Settings:Probe:BaseUrl"] = "https://probe.example",
            ["Gateway:Plugins:Settings:Other:BaseUrl"] = "https://other.example"
        });
        var activator = new PluginActivator(host, allowHostServices: false, NullLogger.Instance);

        var plugin = (ProbePlugin)activator.Create(typeof(ProbePlugin))!;

        plugin.Configuration!["BaseUrl"].ShouldBe("https://probe.example");
        plugin.Configuration["Gateway:GovernanceDb:ConnectionString"].ShouldBeNull();
        plugin.Configuration.AsEnumerable().ShouldAllBe(p => !p.Key.Contains("Other", StringComparison.Ordinal));
        plugin.Services!.GetService(typeof(IKeyVaultSecretProvider)).ShouldBeNull();
        plugin.Services.GetService(typeof(Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>)).ShouldBeNull();
        plugin.Services.GetService(typeof(IConfiguration)).ShouldBeSameAs(plugin.Configuration);
        plugin.Logger.ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Activator_ByDefault_CannotSatisfyAConstructorThatWantsTheSecretProvider()
    {
        var activator = new PluginActivator(HostServices(new Dictionary<string, string?>()), allowHostServices: false, NullLogger.Instance);

        activator.Create(typeof(SecretProviderPlugin)).ShouldBeNull();
        activator.Create(typeof(SecretProviderPluginWithFallback)).ShouldBeOfType<SecretProviderPluginWithFallback>().Provider.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Activator_CompatibilitySwitch_RestoresTheHostServices()
    {
        var host = HostServices(new Dictionary<string, string?> { ["Gateway:GovernanceDb:ConnectionString"] = "x" });
        var activator = new PluginActivator(host, allowHostServices: true, NullLogger.Instance);

        activator.Create(typeof(SecretProviderPlugin)).ShouldBeOfType<SecretProviderPlugin>().Provider.ShouldNotBeNull();
        ((ProbePlugin)activator.Create(typeof(ProbePlugin))!).Configuration!["Gateway:GovernanceDb:ConnectionString"].ShouldBe("x");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CompatibilitySwitch_DefaultsToOff()
    {
        new Autheris.Domain.Options.PluginsOptions().AllowHostServices.ShouldBeFalse();
    }

    private static ServiceProvider HostServices(Dictionary<string, string?> values)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        services.AddSingleton(Substitute.For<IKeyVaultSecretProvider>());
        services.AddLogging();
        services.AddOptions();
        return services.BuildServiceProvider();
    }

    public sealed class ProbePlugin : IHttpDataSourcePlugin
    {
        public ProbePlugin(IConfiguration configuration, IServiceProvider services, ILogger<ProbePlugin> logger)
        {
            Configuration = configuration;
            Services = services;
            Logger = logger;
        }

        public IConfiguration? Configuration { get; }
        public IServiceProvider? Services { get; }
        public ILogger<ProbePlugin>? Logger { get; }
        public string Name => "Probe";

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([]);
    }

    public sealed class SecretProviderPlugin : IHttpDataSourcePlugin
    {
        public SecretProviderPlugin(IKeyVaultSecretProvider provider) => Provider = provider;

        public IKeyVaultSecretProvider? Provider { get; }
        public string Name => "Hungry";

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([]);
    }

    public sealed class SecretProviderPluginWithFallback : IHttpDataSourcePlugin
    {
        public SecretProviderPluginWithFallback()
        {
        }

        public SecretProviderPluginWithFallback(IKeyVaultSecretProvider provider) => Provider = provider;

        public IKeyVaultSecretProvider? Provider { get; }
        public string Name => "HungryWithFallback";

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([]);
    }

    private sealed class SecretReadingPlugin : IHttpDataSourcePlugin
    {
        public string Name => "Recorder";
        public string Name_ { get; set; } = "apiKey";
        public IReadOnlyDictionary<string, string>? Settings { get; private set; }
        public string? Secret { get; private set; }
        public string? ContextText { get; private set; }

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
        {
            Settings = context.Settings;
            ContextText = context.ToString();
            Secret = context.Secrets.Get(Name_);
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([]);
        }
    }

    private sealed class CapturingLogger : ILogger<PluginHttpDataSourceExecutor>
    {
        private readonly StringBuilder _text = new();

        public string Text
        {
            get
            {
                lock (_text)
                {
                    return _text.ToString();
                }
            }
        }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_text)
            {
                _text.AppendLine(formatter(state, exception)).AppendLine(exception?.ToString());
            }
        }
    }
}
