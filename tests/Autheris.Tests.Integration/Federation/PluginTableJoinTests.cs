namespace Autheris.Tests.Integration.Federation;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;
using Table = Autheris.Domain.Model.Table;

/// <summary>#1930: a test HTTP plugin answering one license row per requested device (no device echo) and recording its calls.</summary>
public sealed class IntegrationLicensePlugin : IHttpDataSourcePlugin
{
    public const string PluginName = "IntegrationLicensePlugin";

    private readonly ConcurrentQueue<string> _calls = new();

    public string Name => PluginName;

    public IReadOnlyList<string> Calls => _calls.ToArray();

    public void Reset() => _calls.Clear();

    public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
    {
        var device = context.Arguments.TryGetValue("devices", out var value) ? value?.ToString() : null;
        _calls.Enqueue(device ?? "<none>");
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = device is null
            ? []
            : [new Dictionary<string, object?> { ["licconversion"] = "L-" + device }];
        return Task.FromResult(rows);
    }
}

/// <summary>
/// #1930: the whole gateway (WebSQL endpoint, consent, cross-source planner, staging, plugin executor, DuckDB) over a PostgreSQL source and
/// a declared plugin table whose required argument <c>devices</c> is bound to the join keys of the SQL table.
/// </summary>
public sealed class PluginTableJoinFixture : IAsyncLifetime
{
    public const string AliceSid = "S-1-5-21-PLUGINJOIN-ALICE";

    public IntegrationLicensePlugin Plugin { get; } = new();

    private WebApplicationFactory<Program>? _factory;

    public async Task InitializeAsync()
    {
        var md = PostgresDataSource.Create("pluginjoinmd", """
            CREATE TABLE crane (serial_number TEXT, crane_type TEXT);
            INSERT INTO crane VALUES ('SN1', 'A'), ('SN2', 'A'), ('SN2', 'A'), ('SN3', 'B'), (NULL, 'A');
            CREATE TABLE crane_masked (serial_number TEXT, crane_type TEXT);
            INSERT INTO crane_masked VALUES ('SN1', 'A');
            """);

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "10000");
            b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            b.UseSetting("Gateway:GovernanceDb:ConnectionString", GovernanceTestDatabase.Create("Tables"));
            b.UseSetting("Gateway:DataSources:Connections:md:Provider", "PostgreSql");
            b.UseSetting("Gateway:DataSources:Connections:md:DefaultSchema", "main");
            b.UseSetting("Gateway:DataSources:Connections:md:ConnectionString", md);
            b.UseSetting("Gateway:WebSql:Enabled", "true");
            b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "md");
            b.UseSetting("Gateway:DataSources:Allowlist:0", "ext");
            b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
            b.UseSetting("Gateway:WebSql:CrossSource:AllowedPlugins:0", IntegrationLicensePlugin.PluginName);
            // #1934: the OLAP endpoint stages the same plugin table (OLAP must be a cross-source transport of its own).
            b.UseSetting("Gateway:WebSql:CrossSource:AllowedTransports:0", "WebSql");
            b.UseSetting("Gateway:WebSql:CrossSource:AllowedTransports:1", "Olap");
            b.UseSetting("Gateway:DuckDbOlap:Enabled", "true");
        });

        _factory.Services.GetRequiredService<IPluginManager>().RegisterPlugin(Plugin);
        await SeedAsync();
    }

    public Task DisposeAsync()
    {
        _factory?.Dispose();
        NpgsqlConnection.ClearAllPools();
        return Task.CompletedTask;
    }

    public async Task<(HttpStatusCode Status, JsonDocument Body)> SqlAsync(string sql)
    {
        using var client = _factory!.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", AliceSid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        using var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql });
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, JsonDocument.Parse(text.Length == 0 ? "{}" : text));
    }

    /// <summary>#1934: <c>POST /api/v1/olap/query</c> with the client SQL and the tables to stage.</summary>
    public async Task<(HttpStatusCode Status, JsonDocument Body)> OlapAsync(string sql, params string[] tableNames)
    {
        using var client = _factory!.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", AliceSid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        using var response = await client.PostAsJsonAsync("/api/v1/olap/query", new { sql, tableNames });
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, JsonDocument.Parse(text.Length == 0 ? "{}" : text));
    }

    private async Task SeedAsync()
    {
        using var scope = _factory!.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();

        async Task RegisterAsync(TableIdentifier id, Table table, ColumnAccessLevel keyAccess, params string[] columns)
        {
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = table with { Id = Guid.NewGuid(), DisplayName = id.TableName, TableName = id.TableName, SchemaName = id.Schema, SourceName = id.Domain, IsActive = true },
                Identifier = id,
                Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
            });
            var meta = (await repo.GetTableMetadataAsync(id))!;
            await repo.CreateConsentAsync(new Consent
            {
                TableId = meta.Table.Id,
                TableIdentifier = meta.Identifier,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid(AliceSid),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                ColumnRules = meta.Columns.Select(c => new ConsentColumnRule
                {
                    ColumnName = c.ColumnName,
                    AccessLevel = c.ColumnName == "serial_number" ? keyAccess : ColumnAccessLevel.Clear
                }).ToList()
            });
        }

        var sql = new Table { SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql };
        await RegisterAsync(new TableIdentifier("md", "main", "crane"), sql, ColumnAccessLevel.Clear, "serial_number", "crane_type");
        await RegisterAsync(new TableIdentifier("md", "main", "crane_masked"), sql, ColumnAccessLevel.Mask, "serial_number", "crane_type");

        PluginTableDefinition.TryBuild(
            new PluginTableSpec(
                IntegrationLicensePlugin.PluginName,
                [new PluginTableColumnSpec("licconversion", "string")],
                [new PluginTableArgumentSpec("devices", "string", Required: true)],
                [],
                ExpectedRows: 5),
            _ => true,
            out var definition,
            out var error).ShouldBeTrue(error);
        await RegisterAsync(
            new TableIdentifier("ext", "lic", "license"),
            new Table { DataSourceType = DataSourceType.HttpPlugin, PluginName = IntegrationLicensePlugin.PluginName, HttpEndpoint = definition!.CallContract },
            ColumnAccessLevel.Clear,
            "licconversion");
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class PluginTableJoinCollection : ICollectionFixture<PluginTableJoinFixture>
{
    public const string Name = "PluginTableJoin";
}

/// <summary>#1930: a SQL table joined to a declared plugin table on its required argument, end to end through <c>POST /api/v1/sql</c>.</summary>
[Collection(PluginTableJoinCollection.Name)]
public sealed class PluginTableJoinTests(PluginTableJoinFixture fixture) : IAsyncLifetime
{
    public Task InitializeAsync()
    {
        fixture.Plugin.Reset();
        return Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task JoinOnRequiredArgument_BindsTheFilteredDrivingKeys_OneCallPerDistinctKey()
    {
        var (status, body) = await fixture.SqlAsync(
            "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN ext.lic.license s ON s.devices = c.serial_number " +
            "WHERE c.crane_type = 'A' ORDER BY c.serial_number LIMIT 100");

        using (body)
        {
            status.ShouldBe(HttpStatusCode.OK, body.RootElement.ToString());
            var rows = body.RootElement.GetProperty("rows").EnumerateArray()
                .Select(r => r.ValueKind == JsonValueKind.Array
                    ? $"{r[0].GetString()}:{r[1].GetString()}"
                    : $"{r.GetProperty("serial_number").GetString()}:{r.GetProperty("licconversion").GetString()}")
                .ToList();
            rows.ShouldBe(["SN1:L-SN1", "SN2:L-SN2", "SN2:L-SN2"]);
        }

        fixture.Plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["SN1", "SN2"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskedDrivingKey_IsNeverHandedToThePlugin()
    {
        var (status, body) = await fixture.SqlAsync(
            "SELECT c.crane_type, s.licconversion FROM md.main.crane_masked c JOIN ext.lic.license s ON s.devices = c.serial_number LIMIT 100");

        using (body)
        {
            ((int)status).ShouldBeInRange(400, 499);
        }

        fixture.Plugin.Calls.ShouldBeEmpty();
    }
}
