namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1930: <c>PUT /api/v1/catalog/datasets/{id}/definition</c> with <c>kind: "plugin"</c>.</summary>
public sealed class PluginTableDefinitionEndpointTests
{
    private const string DatasetId = "ext.weather.forecast";
    private static readonly TableIdentifier TableId = new("ext", "weather", "forecast");

    private static IOptions<GatewayOptions> Options_() => Options.Create(new GatewayOptions
    {
        DataSources = new SqlDataSourceOptions { Allowlist = ["ext"] }
    });

    private static DefaultHttpContext Context(bool dryRun = false, params string[] loadedPlugins)
    {
        var plugins = Substitute.For<IPluginManager>();
        plugins.GetPlugin(Arg.Any<string>()).Returns((IHttpDataSourcePlugin?)null);
        foreach (var name in loadedPlugins)
        {
            var plugin = Substitute.For<IHttpDataSourcePlugin>();
            plugin.Name.Returns(name);
            plugins.GetPlugin(name).Returns(plugin);
        }

        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddSingleton(plugins).BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "admin"), new Claim(ClaimTypes.Role, "GovernanceAdmin")], "TestAuth"))
        };
        if (dryRun)
        {
            context.Request.QueryString = new QueryString("?dryRun=true");
        }

        return context;
    }

    private static CatalogDatasetDefinitionRequest Request(string plugin = "SampleWeatherPlugin", string kind = "plugin") => new(
        SchemaVersion: 1,
        DataSource: "ext",
        Kind: kind,
        Columns:
        [
            new CatalogDatasetDefinitionColumn("city", "string"),
            new CatalogDatasetDefinitionColumn("temperature", "number", Description: "Celsius"),
            new CatalogDatasetDefinitionColumn("reporter", "string", Sensitive: true)
        ],
        PrimaryKey: ["city"],
        Plugin: new CatalogDatasetPluginDefinition(
            plugin,
            [new CatalogDatasetPluginArgument("city", Required: true), new CatalogDatasetPluginArgument("cities", Array: true)],
            ExpectedRows: 10,
            MaxConcurrentCalls: 2,
            TimeoutSeconds: 5));

    private static int Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode ?? StatusCodes.Status200OK;

    [Fact]
    public async Task Put_PluginKind_CreatesPluginTable_AndAudits()
    {
        var repo = new Repo();
        var audit = new Audit();

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, audit, Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        var stored = repo.Stored.ShouldNotBeNull();
        stored.Table.DataSourceType.ShouldBe(DataSourceType.HttpPlugin);
        stored.Table.PluginName.ShouldBe("SampleWeatherPlugin");
        stored.Table.HttpEndpoint!.ExpectedRows.ShouldBe(10);
        stored.Table.HttpEndpoint.MaxConcurrentRequests.ShouldBe(2);
        stored.Table.HttpEndpoint.Timeout.ShouldBe(TimeSpan.FromSeconds(5));
        stored.Table.HttpEndpoint.Parameters.Count.ShouldBe(2);
        stored.PrimaryKeyColumns.ShouldBe(["city"]);
        stored.ColumnClassifications.Keys.ShouldBe(["reporter"]);
        audit.Entries.ShouldHaveSingleItem().EventType.ShouldBe(AuditEventTypes.CatalogKeyDefinitionChanged);
        audit.Entries[0].DetailsJson.ShouldContain("\"kind\":\"plugin\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_PluginKind_DryRun_ValidatesWithoutWriting()
    {
        var repo = new Repo();
        var audit = new Audit();

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, audit, Options_(), Context(true, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        repo.UpsertCalls.ShouldBe(0);
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_PluginKind_UnknownPlugin_IsRejected_AlsoOnDryRun()
    {
        var repo = new Repo();

        var applied = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(false, "Other"), CancellationToken.None);
        var dryRun = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(true, "Other"), CancellationToken.None);

        Status(applied).ShouldBe(StatusCodes.Status400BadRequest);
        Status(dryRun).ShouldBe(StatusCodes.Status400BadRequest);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_SqlKind_WithDryRun_IsRefused_InsteadOfWriting()
    {
        var repo = new Repo();

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(kind: "table"), repo, new Audit(), Options_(), Context(true, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_PluginKind_OverGitManagedTable_IsConflict()
    {
        var repo = new Repo
        {
            Stored = new TableMetadata
            {
                Identifier = TableId,
                Table = new Table
                {
                    DataSourceType = DataSourceType.HttpPlugin,
                    PluginName = "SampleWeatherPlugin",
                    DocumentationSource = HttpApiSyncService.ManagedDocumentationSource
                }
            }
        };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status409Conflict);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_PluginKind_OverSqlTable_IsRefused()
    {
        var repo = new Repo { Stored = new TableMetadata { Identifier = TableId, Table = new Table { DataSourceType = DataSourceType.Sql } } };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_PluginKind_Replace_KeepsGovernanceRatchet()
    {
        var repo = new Repo();
        await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);
        var stored = repo.Stored!;
        repo.Stored = stored with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["city"] = new() { RuleType = "REDACT" } },
            Table = stored.Table with { MinGroupSize = 3 }
        };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request(), repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        repo.Stored!.ColumnMaskingRules.ShouldContainKey("city");
        repo.Stored.Table.MinGroupSize.ShouldBe(3);
        repo.Stored.Table.Id.ShouldBe(stored.Table.Id);
        repo.Stored.Table.HttpEndpoint!.Id.ShouldBe(stored.Table.HttpEndpoint!.Id);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("limit")]
    [InlineData("bad name")]
    public async Task Put_PluginKind_MalformedArgument_IsRejected(string argument)
    {
        var repo = new Repo();
        var request = Request() with
        {
            Plugin = new CatalogDatasetPluginDefinition("SampleWeatherPlugin", [new CatalogDatasetPluginArgument(argument)])
        };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, request, repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
        repo.UpsertCalls.ShouldBe(0);
    }

    [Fact]
    public async Task Put_PluginKind_WithoutPluginMember_IsRejected()
    {
        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, Request() with { Plugin = null }, new Repo(), new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
    }

    private static CatalogDatasetDefinitionRequest WithPluginConfiguration(
        IReadOnlyDictionary<string, System.Text.Json.JsonElement>? settings,
        IReadOnlyDictionary<string, string>? secrets = null)
    {
        var request = Request();
        return request with { Plugin = request.Plugin! with { Settings = settings, Secrets = secrets } };
    }

    private static System.Text.Json.JsonElement Json(string raw) => System.Text.Json.JsonDocument.Parse(raw).RootElement.Clone();

    [Fact]
    public async Task Put_Issue1935_PluginSettings_AreStoredOnTheCallContract_AndAuditedAsCount()
    {
        var repo = new Repo();
        var audit = new Audit();
        var settings = new Dictionary<string, System.Text.Json.JsonElement>
        {
            ["baseUrl"] = Json("\"https://weather.example.com\""),
            ["retries"] = Json("3"),
            ["live"] = Json("true")
        };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, WithPluginConfiguration(settings), repo, audit, Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status200OK);
        var stored = repo.Stored!.Table.HttpEndpoint!.PluginSettings!;
        stored["baseUrl"].ShouldBe("https://weather.example.com");
        stored["retries"].ShouldBe("3");
        stored["live"].ShouldBe("true");
        audit.Entries.ShouldHaveSingleItem().DetailsJson.ShouldContain("\"settings\":3");
        audit.Entries[0].DetailsJson.ShouldNotContain("weather.example.com");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Put_Issue1935_PluginSecrets_AreRefused_AlsoOnDryRun()
    {
        var secrets = new Dictionary<string, string> { ["apiKey"] = "datasource:ext:_plugin:weather:apikey" };

        foreach (var dryRun in new[] { false, true })
        {
            var repo = new Repo();
            var audit = new Audit();
            var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
                DatasetId, WithPluginConfiguration(null, secrets), repo, audit, Options_(), Context(dryRun, "SampleWeatherPlugin"), CancellationToken.None);

            Status(result).ShouldBe(StatusCodes.Status400BadRequest);
            repo.UpsertCalls.ShouldBe(0);
            audit.Entries.ShouldBeEmpty();
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("password", "\"plain\"")]
    [InlineData("header", "\"Bearer abcdefghijklmnop\"")]
    [InlineData("upstream", "\"https://user:pw@example.com\"")]
    [InlineData("nested", "{\"a\":1}")]
    [InlineData("list", "[1,2]")]
    [InlineData("bad key", "\"x\"")]
    public async Task Put_Issue1935_SecretShapedOrMalformedSettings_AreRefused(string key, string rawValue)
    {
        var repo = new Repo();
        var settings = new Dictionary<string, System.Text.Json.JsonElement> { [key] = Json(rawValue) };

        var result = await CatalogApiEndpoints.PutDatasetDefinitionHandler(
            DatasetId, WithPluginConfiguration(settings), repo, new Audit(), Options_(), Context(false, "SampleWeatherPlugin"), CancellationToken.None);

        Status(result).ShouldBe(StatusCodes.Status400BadRequest);
        repo.UpsertCalls.ShouldBe(0);
    }

    private sealed class Repo : ITableMetadataRepository
    {
        public TableMetadata? Stored { get; set; }
        public int UpsertCalls { get; private set; }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(Stored);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(Stored != null ? [Stored] : []);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            UpsertCalls++;
            // The repository merges the write with the stored state inside its write transaction.
            Stored = Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(metadata, Stored);
            return Task.FromResult(Stored);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) => Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class Audit : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }
}
