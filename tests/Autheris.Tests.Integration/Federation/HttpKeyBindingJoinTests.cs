namespace Autheris.Tests.Integration.Federation;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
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

/// <summary>The legacy lookup endpoint of #1924: <c>GET /api.php?action=getLicense&amp;devices[]=...</c>, one row per device, no device echo.</summary>
public sealed class LegacyLookupHandler : HttpMessageHandler
{
    private readonly ConcurrentQueue<string> _requests = new();

    public IReadOnlyList<string> Requests => _requests.ToArray();

    public void Reset() => _requests.Clear();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri!;
        _requests.Enqueue(Uri.UnescapeDataString(uri.PathAndQuery));
        if (uri.AbsolutePath != "/api.php")
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }

        var devices = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Split('=', 2))
            .Where(p => Uri.UnescapeDataString(p[0]) == "devices[]")
            .Select(p => Uri.UnescapeDataString(p[1]));
        var rows = devices.Select(d => new Dictionary<string, object> { ["licconversion"] = "L-" + d });
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(rows), Encoding.UTF8, "application/json")
        });
    }
}

/// <summary>
/// #1924 (WP-7): the whole gateway (WebSQL endpoint, consent, cross-source planner, staging, DuckDB) over a PostgreSQL source and a mock
/// legacy HTTP lookup whose required argument <c>devices</c> is bound to the join keys of the SQL table.
/// </summary>
public sealed class HttpKeyBindingFixture : IAsyncLifetime
{
    public const string AliceSid = "S-1-5-21-KEYBIND-ALICE";

    public LegacyLookupHandler Upstream { get; } = new();

    private WebApplicationFactory<Program>? _factory;

    public async Task InitializeAsync()
    {
        var md = PostgresDataSource.Create("keybindmd", """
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
            b.UseSetting("Gateway:DataSources:Allowlist:0", "dom");
            b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
            b.ConfigureServices(services =>
            {
                // Only the network handler is replaced; the production pipeline of the client stays in front of the mock.
                services.AddHttpClient(Autheris.Application.Services.DeclarativeHttpDataSourceExecutor.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => Upstream)
                    .SetHandlerLifetime(Timeout.InfiniteTimeSpan);
            });
        });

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

    private async Task SeedAsync()
    {
        using var scope = _factory!.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();

        async Task RegisterAsync(TableIdentifier id, DataSourceType type, HttpEndpointDescriptor? endpoint, ColumnAccessLevel keyAccess, params string[] columns)
        {
            await repo.UpsertTableMetadataAsync(new TableMetadata
            {
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    DisplayName = id.TableName,
                    TableName = id.TableName,
                    SchemaName = id.Schema,
                    SourceType = type == DataSourceType.HttpDeclarative ? "Http" : "PostgreSql",
                    SourceName = id.Domain,
                    DataSourceType = type,
                    HttpEndpoint = endpoint,
                    IsActive = true
                },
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

        await RegisterAsync(new TableIdentifier("md", "main", "crane"), DataSourceType.Sql, null, ColumnAccessLevel.Clear, "serial_number", "crane_type");
        await RegisterAsync(new TableIdentifier("md", "main", "crane_masked"), DataSourceType.Sql, null, ColumnAccessLevel.Mask, "serial_number", "crane_type");
        await RegisterAsync(
            new TableIdentifier("dom", "api", "lookup"),
            DataSourceType.HttpDeclarative,
            new HttpEndpointDescriptor
            {
                BaseUrl = "https://mock.legacy.internal",
                PathTemplate = "/api.php",
                Method = "GET",
                CompleteResponse = true,
                Parameters =
                [
                    new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "getLicense"),
                    new HttpEndpointParameter("devices", HttpParameterLocation.Query, Required: true, WireName: "devices[]")
                ]
            },
            ColumnAccessLevel.Clear,
            "licconversion");
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class HttpKeyBindingCollection : ICollectionFixture<HttpKeyBindingFixture>
{
    public const string Name = "HttpKeyBinding";
}

/// <summary>#1924 (WP-7): a SQL table joined to an HTTP table on its required operation argument, end to end through <c>POST /api/v1/sql</c>.</summary>
[Collection(HttpKeyBindingCollection.Name)]
public sealed class HttpKeyBindingJoinTests(HttpKeyBindingFixture fixture) : IAsyncLifetime
{
    public Task InitializeAsync()
    {
        fixture.Upstream.Reset();
        return Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task JoinOnRequiredArgument_BindsTheFilteredDrivingKeys_OneRequestPerDistinctKey()
    {
        var (status, body) = await fixture.SqlAsync(
            "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN dom.api.lookup s ON s.devices = c.serial_number " +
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

        fixture.Upstream.Requests.OrderBy(r => r, StringComparer.Ordinal).ShouldBe(
        [
            "/api.php?action=getLicense&devices[]=SN1",
            "/api.php?action=getLicense&devices[]=SN2"
        ]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskedDrivingKey_IsNeverSentUpstream()
    {
        var (status, body) = await fixture.SqlAsync(
            "SELECT c.crane_type, s.licconversion FROM md.main.crane_masked c JOIN dom.api.lookup s ON s.devices = c.serial_number LIMIT 100");

        using (body)
        {
            ((int)status).ShouldBeInRange(400, 499);
        }

        fixture.Upstream.Requests.ShouldBeEmpty();
    }
}
