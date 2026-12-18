namespace Autheris.Tests.Unit.Plugins;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Plugins;
using Autheris.Samples.WeatherPlugin;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1930: the sample plugin in <c>samples/</c> compiles against this release and its sync declaration is accepted.</summary>
public sealed class SampleWeatherPluginTests
{
    private static string SampleDeclaration(string name = "weather")
    {
        using var stream = typeof(SampleWeatherPluginTests).Assembly.GetManifestResourceStream($"samples.{name}.api.yaml")
            ?? throw new InvalidOperationException("The sample declaration is not embedded.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static SampleWeatherPlugin Plugin() =>
        new(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { [SampleWeatherPlugin.BaseUrlKey] = "https://weather.test/api" }).Build());

    [Fact]
    public async Task SampleDeclaration_IsAccepted_ByGitSync_AndDeclaresTheForecastTable()
    {
        var repo = new Repo();
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(SampleWeatherPlugin.PluginName).Returns(Plugin());
        var sync = new HttpApiSyncService(repo, Substitute.For<IAuditWriter>(), pluginManager: plugins);

        var result = await sync.ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-1000-SYNC"), ViaSyncPath: true),
            "0123456789abcdef",
            [new HttpApiSyncFile("apis/weather.api.yaml", SampleDeclaration())]));

        result.Count(HttpApiSyncAction.Create).ShouldBe(1);
        var table = repo.Tables.Values.Single();
        table.Identifier.ShouldBe(new TableIdentifier("weather", "ext", "forecast"));
        table.Table.PluginName.ShouldBe(SampleWeatherPlugin.PluginName);
        table.ColumnClassifications.Keys.ShouldBe(["reporter"]);
    }

    [Fact]
    public async Task SamplePlugin_ThroughTheGatewayExecutor_CallsTheApiPerCity_WithBoundArguments()
    {
        var handler = new FakeWeatherApi();
        var executor = Executor(handler);
        var table = (await DeclaredForecastTablesAsync()).Single(t => t.Identifier.Schema == "ext");

        var rows = await executor.ExecuteAsync(Read(table, new Dictionary<string, object?> { ["cities"] = new object[] { "Berlin", "Köln" }, ["days"] = "2", ["ignored"] = "x" }));

        handler.Requests.Select(r => r.Uri).ShouldBe(["https://weather.example.com/forecast?city=Berlin&days=2", "https://weather.example.com/forecast?city=K%C3%B6ln&days=2"]);
        rows.Count.ShouldBe(4);
        rows.Select(r => r["city"]).Distinct().ShouldBe(["Berlin", "Köln"]);
        rows[0]["temperature"].ShouldBe(3.5);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SamplePlugin_TwoSources_UseTheirOwnBaseUrlAndCredential()
    {
        var handler = new FakeWeatherApi();
        var executor = Executor(handler);
        var tables = await DeclaredForecastTablesAsync();
        tables.Select(t => t.Identifier.ToString()).OrderBy(t => t, StringComparer.Ordinal).ShouldBe(["weather.ext.forecast", "weather.meteo.forecast"]);

        foreach (var table in tables.OrderBy(t => t.Identifier.Schema, StringComparer.Ordinal))
        {
            await executor.ExecuteAsync(Read(table, new Dictionary<string, object?> { ["city"] = "Berlin" }));
        }

        handler.Requests.ShouldBe(
        [
            ("https://weather.example.com/forecast?city=Berlin&days=1", "key-of-weather"),
            ("https://api.meteo.example.eu/forecast?city=Berlin&days=1", "key-of-meteo")
        ]);
        tables.Single(t => t.Identifier.Schema == "meteo").Table.HttpEndpoint!.PluginSettings!["units"].ShouldBe("metric");
    }

    [Fact]
    public void SamplePlugin_WithoutDeclaredBaseUrl_UsesItsOwnConfigurationSection()
    {
        Plugin().ShouldNotBeNull();
        new SampleWeatherPlugin(configuration: null).Name.ShouldBe(SampleWeatherPlugin.PluginName);
    }

    private static PluginHttpDataSourceExecutor Executor(FakeWeatherApi handler)
    {
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(handler, disposeHandler: false));
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(SampleWeatherPlugin.PluginName).Returns(Plugin());
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        secrets.GetSecretBytes("datasource:weather:_plugin:weather:apikey").Returns(Encoding.UTF8.GetBytes("key-of-weather\n"));
        secrets.GetSecretBytes("datasource:weather:_plugin:meteo:apikey").Returns(Encoding.UTF8.GetBytes("key-of-meteo"));
        return new PluginHttpDataSourceExecutor(plugins, factory, secrets, NullLogger<PluginHttpDataSourceExecutor>.Instance);
    }

    private static DataSourceExecutionContext Read(TableMetadata table, Dictionary<string, object?> arguments) => new(
        "weather",
        table,
        new ClaimsPrincipal(),
        TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true),
        arguments,
        []);

    private static async Task<IReadOnlyList<TableMetadata>> DeclaredForecastTablesAsync()
    {
        var repo = new Repo();
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(SampleWeatherPlugin.PluginName).Returns(Plugin());
        await new HttpApiSyncService(repo, Substitute.For<IAuditWriter>(), pluginManager: plugins).ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-1000-SYNC"), ViaSyncPath: true),
            "0123456789abcdef",
            [new HttpApiSyncFile("apis/weather.api.yaml", SampleDeclaration()), new HttpApiSyncFile("apis/meteo.api.yaml", SampleDeclaration("meteo"))]));
        return repo.Tables.Values.ToList();
    }

    private sealed class FakeWeatherApi : HttpMessageHandler
    {
        public List<(string Uri, string? ApiKey)> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (Requests)
            {
                Requests.Add((request.RequestUri!.AbsoluteUri, request.Headers.TryGetValues("X-Api-Key", out var key) ? key.Single() : null));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""[{"hour":0,"temperature":3.5,"reporter":"dwd"},{"hour":1,"temperature":3.1,"reporter":"dwd"}]""", Encoding.UTF8, "application/json")
            });
        }
    }

    private sealed class Repo : ITableMetadataRepository
    {
        public Dictionary<TableIdentifier, TableMetadata> Tables { get; } = [];

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(Tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Tables.Values.ToList());

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            Tables[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }
}
