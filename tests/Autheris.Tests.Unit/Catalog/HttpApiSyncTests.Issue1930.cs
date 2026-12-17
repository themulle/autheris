namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Plugins;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1930: HTTP plugin tables declared with <c>kind: plugin</c> in Git sync.</summary>
public sealed partial class HttpApiSyncTests
{
    private const string WeatherPlugin = "SampleWeatherPlugin";

    private static readonly string WeatherPluginYaml = """
        kind: plugin
        sourceName: weather
        schema: ext
        plugin: SampleWeatherPlugin
        tags:
          - weather
        tables:
          forecast:
            description: Hourly forecast per city
            expectedRows: 24
            maxConcurrentCalls: 4
            timeoutSeconds: 10
            primaryKey: [city, hour]
            columns:
              - { name: city, type: string }
              - { name: hour, type: integer }
              - { name: temperature, type: number, description: Celsius }
              - { name: reporter, type: string, sensitive: true }
            arguments:
              - { name: city, type: string, required: true }
              - { name: days, type: integer }
              - { name: cities, type: string, array: true }
        """;

    private static (HttpApiSyncService Service, FakeTableMetadataRepository Repo, FakeAuditWriter Audit) CreatePluginHarness(params string[] loadedPlugins)
    {
        var repo = new FakeTableMetadataRepository();
        var audit = new FakeAuditWriter();
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(Arg.Any<string>()).Returns((IHttpDataSourcePlugin?)null);
        foreach (var name in loadedPlugins)
        {
            var plugin = Substitute.For<IHttpDataSourcePlugin>();
            plugin.Name.Returns(name);
            plugins.GetPlugin(name).Returns(plugin);
        }

        return (new HttpApiSyncService(repo, audit, pluginManager: plugins), repo, audit);
    }

    private static HttpApiSyncRequest PluginRequest(string yaml, string commit = ValidCommit, string? planHash = null) =>
        new(DefaultCaller(), commit, [new HttpApiSyncFile("apis/weather.api.yaml", yaml)], PlanHash: planHash);

    private static TableIdentifier ForecastId => new("default", "ext", "forecast");

    [Fact]
    public async Task ApplyAsync_Issue1930_CreatesPluginTable_WithCallContract_Keys_AndPiiClassification()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);

        var result = await service.ApplyAsync(PluginRequest(WeatherPluginYaml));

        result.Count(HttpApiSyncAction.Create).ShouldBe(1);
        var table = repo.Tables[ForecastId];
        table.Table.DataSourceType.ShouldBe(DataSourceType.HttpPlugin);
        table.Table.PluginName.ShouldBe(WeatherPlugin);
        table.Table.Description.ShouldBe("Hourly forecast per city");
        table.Table.Tags.ShouldBe(["weather"]);
        HttpApiSyncService.IsGitManaged(table).ShouldBeTrue();
        table.Columns.Select(c => c.ColumnName).ShouldBe(["city", "hour", "temperature", "reporter"]);
        table.ColumnClassifications.Keys.ShouldBe(["reporter"]);
        table.PrimaryKeyColumns.ShouldBe(["city", "hour"]);

        var contract = table.Table.HttpEndpoint!;
        contract.Name.ShouldBe(WeatherPlugin);
        contract.BaseUrl.ShouldBeEmpty();
        contract.ExpectedRows.ShouldBe(24);
        contract.MaxConcurrentRequests.ShouldBe(4);
        contract.Timeout.ShouldBe(TimeSpan.FromSeconds(10));
        contract.Parameters.ShouldBe(
        [
            new HttpEndpointParameter("city", HttpParameterLocation.Query, "string", Required: true),
            new HttpEndpointParameter("days", HttpParameterLocation.Query, "integer"),
            new HttpEndpointParameter("cities", HttpParameterLocation.Query, "array", Format: "string")
        ]);
        HttpEndpointParameterRules.IsRepeatable(contract.Parameters[2]).ShouldBeTrue();
    }

    [Fact]
    public async Task ApplyAsync_Issue1930_SameDeclarationTwice_IsUnchanged()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        await service.ApplyAsync(PluginRequest(WeatherPluginYaml));

        var second = await service.ApplyAsync(PluginRequest(WeatherPluginYaml, NextCommit));

        second.Count(HttpApiSyncAction.Unchanged).ShouldBe(1);
        second.Count(HttpApiSyncAction.Update).ShouldBe(0);
    }

    [Fact]
    public async Task ApplyAsync_Issue1930_ChangedArgument_IsUpdate_AndKeepsGovernance()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        await service.ApplyAsync(PluginRequest(WeatherPluginYaml));
        var stored = repo.Tables[ForecastId];
        repo.Tables[ForecastId] = stored with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["city"] = new() { RuleType = "REDACT" } },
            Table = stored.Table with { MinGroupSize = 5 }
        };

        var changed = WeatherPluginYaml.Replace("- { name: days, type: integer }", "- { name: days, type: integer, required: true }", StringComparison.Ordinal);
        var result = await service.ApplyAsync(PluginRequest(changed, NextCommit));

        result.Count(HttpApiSyncAction.Update).ShouldBe(1);
        var updated = repo.Tables[ForecastId];
        updated.Table.HttpEndpoint!.Parameters.Single(p => p.Name == "days").Required.ShouldBeTrue();
        updated.ColumnMaskingRules.ShouldContainKey("city");
        updated.Table.MinGroupSize.ShouldBe(5);
        updated.Table.HttpEndpoint.Id.ShouldBe(stored.Table.HttpEndpoint!.Id);
    }

    [Fact]
    public async Task ApplyAsync_Issue1930_ConcurrencyOrTimeoutChange_IsUpdate()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        await service.ApplyAsync(PluginRequest(WeatherPluginYaml));

        var result = await service.ApplyAsync(PluginRequest(WeatherPluginYaml.Replace("timeoutSeconds: 10", "timeoutSeconds: 20", StringComparison.Ordinal), NextCommit));

        result.Count(HttpApiSyncAction.Update).ShouldBe(1);
    }

    [Fact]
    public async Task ApplyAsync_Issue1930_RemovedTable_IsDeactivatedWithPlanHash()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        await service.ApplyAsync(PluginRequest(WeatherPluginYaml));
        var emptied = """
            kind: plugin
            sourceName: weather
            schema: ext
            plugin: SampleWeatherPlugin
            removeAll: true
            """;

        var plan = await service.PlanAsync(PluginRequest(emptied, NextCommit));
        plan.Count(HttpApiSyncAction.Deactivate).ShouldBe(1);
        await service.ApplyAsync(PluginRequest(emptied, NextCommit, plan.PlanHash));

        repo.Tables[ForecastId].Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public async Task PlanAsync_Issue1930_PlanHash_CoversPluginContract()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin, "OtherPlugin");

        var first = await service.PlanAsync(PluginRequest(WeatherPluginYaml));
        var otherPlugin = await service.PlanAsync(PluginRequest(WeatherPluginYaml.Replace("plugin: SampleWeatherPlugin", "plugin: OtherPlugin", StringComparison.Ordinal)));
        var otherArgument = await service.PlanAsync(PluginRequest(WeatherPluginYaml.Replace("name: days, type: integer", "name: days, type: number", StringComparison.Ordinal)));
        var otherKey = await service.PlanAsync(PluginRequest(WeatherPluginYaml.Replace("primaryKey: [city, hour]", "primaryKey: [city]", StringComparison.Ordinal)));
        var notSensitive = await service.PlanAsync(PluginRequest(WeatherPluginYaml.Replace(", sensitive: true", string.Empty, StringComparison.Ordinal)));

        new[] { otherPlugin.PlanHash, otherArgument.PlanHash, otherKey.PlanHash, notSensitive.PlanHash }.ShouldAllBe(h => h != first.PlanHash);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlanAndApply_Issue1930_UnknownPlugin_IsRejected_WithoutWrites()
    {
        var (service, repo, audit) = CreatePluginHarness("SomethingElse");

        var plan = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(PluginRequest(WeatherPluginYaml)));
        var apply = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(WeatherPluginYaml)));

        plan.Reason.ShouldBe(HttpApiSyncReasons.PluginNotLoaded);
        apply.Reason.ShouldBe(HttpApiSyncReasons.PluginNotLoaded);
        repo.UpsertCount.ShouldBe(0);
        audit.Entries.ShouldContain(e => e.Decision == "DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_Issue1930_WithoutPluginManager_FailsClosed()
    {
        var (service, repo, _) = CreateHarness();

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(WeatherPluginYaml)));

        ex.Reason.ShouldBe(HttpApiSyncReasons.PluginNotLoaded);
        repo.UpsertCount.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("baseUrl: https://evil.example.com\n", HttpApiSyncReasons.UnknownKey)]
    [InlineData("auth:\n  type: none\n", HttpApiSyncReasons.UnknownKey)]
    [InlineData("secretRef: datasource:default:_gitsync:weather:key\n", HttpApiSyncReasons.UnknownKey)]
    [InlineData("apiKey: plain\n", HttpApiSyncReasons.PlaintextSecretForbidden)]
    [InlineData("defaultPagination:\n  strategy: offsetLimit\n", HttpApiSyncReasons.UnknownKey)]
    public async Task ApplyAsync_Issue1930_TransportOrSecretKeys_AreRefused(string extra, string reason)
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(PluginRequest(extra + WeatherPluginYaml)));

        ex.Reason.ShouldBe(reason);
        repo.UpsertCount.ShouldBe(0);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: \"ci ty\", type: string }")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: limit, type: string }")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: tenant_id, type: string }")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: days, type: string }")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: city, type: object }")]
    [InlineData("- { name: city, type: string, required: true }", "- { name: city, type: string, injected: x }")]
    [InlineData("- { name: hour, type: integer }", "- { name: city, type: integer }")]
    [InlineData("- { name: hour, type: integer }", "- { name: hour, type: blob }")]
    [InlineData("primaryKey: [city, hour]", "primaryKey: [nope]")]
    [InlineData("expectedRows: 24", "expectedRows: 0")]
    [InlineData("maxConcurrentCalls: 4", "maxConcurrentCalls: 17")]
    [InlineData("timeoutSeconds: 10", "timeoutSeconds: 121")]
    public async Task ApplyAsync_Issue1930_MalformedDeclaration_IsRejected(string original, string replacement)
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(
            () => service.ApplyAsync(PluginRequest(WeatherPluginYaml.Replace(original, replacement, StringComparison.Ordinal))));

        ex.Reason.ShouldBeOneOf(HttpApiSyncReasons.FieldInvalid, HttpApiSyncReasons.UnknownKey);
        repo.UpsertCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_Issue1930_PluginDeclarationWithOpenApiFile_IsRejected()
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [new HttpApiSyncFile("apis/weather.api.yaml", WeatherPluginYaml), new HttpApiSyncFile("apis/weather.openapi.json", SampleOpenApiJson)]);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));

        ex.Reason.ShouldBe(HttpApiSyncReasons.UnpairedFile);
    }

    [Theory]
    [InlineData("kind: grpc\n", HttpApiSyncReasons.FieldInvalid)]
    [InlineData("", HttpApiSyncReasons.UnknownKey)]
    public async Task ApplyAsync_Issue1930_UnknownKind_OrPluginKeyInHttpFile_IsRejected(string kindLine, string reason)
    {
        var (service, _, _) = CreatePluginHarness(WeatherPlugin);
        var yaml = WeatherPluginYaml.Replace("kind: plugin\n", kindLine, StringComparison.Ordinal);
        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [new HttpApiSyncFile("apis/weather.api.yaml", yaml), new HttpApiSyncFile("apis/weather.openapi.json", SampleOpenApiJson)]);

        var ex = await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request));

        ex.Reason.ShouldBe(reason);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_Issue1930_ExistingDeclarativeHttpTable_OfSameName_IsDrift()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        repo.Tables[ForecastId] = new TableMetadata
        {
            Identifier = ForecastId,
            Table = new Table
            {
                SchemaName = "ext",
                TableName = "forecast",
                DataSourceType = DataSourceType.HttpDeclarative,
                DocumentationSource = HttpApiSyncService.ManagedDocumentationSource,
                SourceMeta = new Dictionary<string, string> { [HttpApiSyncService.ApiSourceMetaKey] = "weather" },
                HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://weather.example.com", PathTemplate = "/forecast" }
            }
        };

        var result = await service.ApplyAsync(PluginRequest(WeatherPluginYaml));

        result.Items.Single(i => i.Name == "forecast").Reason.ShouldBe("DATA_SOURCE_TYPE_DIFFERS");
        repo.Tables[ForecastId].Table.DataSourceType.ShouldBe(DataSourceType.HttpDeclarative);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ApplyAsync_Issue1930_PluginTableNotManagedByGit_IsDrift()
    {
        var (service, repo, _) = CreatePluginHarness(WeatherPlugin);
        repo.Tables[ForecastId] = new TableMetadata
        {
            Identifier = ForecastId,
            Table = new Table { SchemaName = "ext", TableName = "forecast", DataSourceType = DataSourceType.HttpPlugin, PluginName = WeatherPlugin }
        };

        var result = await service.ApplyAsync(PluginRequest(WeatherPluginYaml));

        result.Items.Single(i => i.Name == "forecast").Reason.ShouldBe("NOT_GIT_MANAGED");
    }
}
