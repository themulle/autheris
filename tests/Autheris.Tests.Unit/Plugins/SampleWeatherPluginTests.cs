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
    private static string SampleDeclaration()
    {
        using var stream = typeof(SampleWeatherPluginTests).Assembly.GetManifestResourceStream("samples.weather.api.yaml")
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
        var factory = Substitute.For<IHttpClientFactory>();
        factory.CreateClient(Arg.Any<string>()).Returns(_ => new HttpClient(handler, disposeHandler: false));
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(SampleWeatherPlugin.PluginName).Returns(Plugin());
        var executor = new PluginHttpDataSourceExecutor(plugins, factory, NullLogger<PluginHttpDataSourceExecutor>.Instance);
        var table = await DeclaredForecastTableAsync();
        var decision = TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), null, hasUnconstrainedColumnAllow: true);

        var rows = await executor.ExecuteAsync(new DataSourceExecutionContext(
            "weather",
            table,
            new ClaimsPrincipal(),
            decision,
            new Dictionary<string, object?> { ["cities"] = new object[] { "Berlin", "Köln" }, ["days"] = "2", ["ignored"] = "x" },
            []));

        handler.Requests.ShouldBe(["https://weather.test/api/forecast?city=Berlin&days=2", "https://weather.test/api/forecast?city=K%C3%B6ln&days=2"]);
        rows.Count.ShouldBe(4);
        rows.Select(r => r["city"]).Distinct().ShouldBe(["Berlin", "Köln"]);
        rows[0]["temperature"].ShouldBe(3.5);
    }

    private static async Task<TableMetadata> DeclaredForecastTableAsync()
    {
        var repo = new Repo();
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(SampleWeatherPlugin.PluginName).Returns(Plugin());
        await new HttpApiSyncService(repo, Substitute.For<IAuditWriter>(), pluginManager: plugins).ApplyAsync(new HttpApiSyncRequest(
            new HttpApiSyncCaller(new Sid("S-1-5-21-1000-SYNC"), ViaSyncPath: true),
            "0123456789abcdef",
            [new HttpApiSyncFile("apis/weather.api.yaml", SampleDeclaration())]));
        return repo.Tables.Values.Single();
    }

    private sealed class FakeWeatherApi : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (Requests)
            {
                Requests.Add(request.RequestUri!.AbsoluteUri);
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
