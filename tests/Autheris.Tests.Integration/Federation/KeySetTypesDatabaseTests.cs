namespace Autheris.Tests.Integration.Federation;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Integration.Governance;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Shouldly;
using Xunit;
using Table = Autheris.Domain.Model.Table;

/// <summary>
/// Two gateways over the same PostgreSQL and SQL Server databases: one with the default key-set limits and one whose limit is zero keys, which
/// therefore reads every table whole. Per key type, a customers table (three keys, two of them of the customer <c>x</c>) and an orders table.
/// </summary>
public sealed class KeySetTypesFixture : IAsyncLifetime
{
    private const string AliceSid = "S-1-5-21-KEYSETTYPES-ALICE";

    /// <summary>Source, name of the type in the test, declared type, column type, three keys, whether the keys are sent.</summary>
    internal static readonly (string Source, string Name, string Declared, string Type, string[] Keys, bool Reduced)[] Types =
    [
        ("pgs", "int", "integer", "integer", ["1", "2", "3"], true),
        ("pgs", "bigint_as_numeric", "numeric(20,0)", "bigint", ["9007199254740993", "2", "3"], true),
        ("pgs", "numeric", "numeric(20,4)", "numeric(20,4)", ["1.5000", "2.25", "3"], true),
        ("pgs", "varchar", "varchar(50)", "varchar(50)", ["'Ä b'", "'B'", "'b'"], true),
        ("pgs", "text", "text", "text", ["'Ä b'", "'B'", "''"], true),
        ("pgs", "uuid", "uuid", "uuid", ["'0a000000-0000-0000-0000-000000000001'", "'0A000000-0000-0000-0000-000000000002'", "'0a000000-0000-0000-0000-000000000003'"], false),
        ("pgs", "uuid_as_varchar", "varchar", "uuid", ["'0a000000-0000-0000-0000-000000000001'", "'0A000000-0000-0000-0000-000000000002'", "'0a000000-0000-0000-0000-000000000003'"], false),
        ("pgs", "date", "date", "date", ["'2026-01-31'", "'2026-02-28'", "'1999-12-31'"], false),
        ("pgs", "timestamp", "timestamp", "timestamp", ["'2026-01-31 10:11:12.345678'", "'2026-02-28'", "'1999-12-31'"], false),
        ("pgs", "timestamptz", "timestamp with time zone", "timestamptz", ["'2026-01-31 10:11:12+02'", "'2026-02-28 00:00+00'", "'1999-12-31 00:00+00'"], false),
        ("pgs", "binary", "bytea", "bytea", ["'\\x0102'", "'\\x00ff'", "'\\x03'"], false),
        ("mss", "int", "int", "int", ["1", "2", "3"], true),
        ("mss", "decimal", "decimal(20,4)", "decimal(20,4)", ["1.5000", "2.25", "3"], true),
        ("mss", "nvarchar", "nvarchar(50)", "nvarchar(50)", ["N'Ä b'", "N'B'", "N'c'"], true),
        ("mss", "varchar", "varchar(50)", "varchar(50)", ["'Ä b'", "'B'", "'c'"], true),
        ("mss", "uniqueidentifier", "uniqueidentifier", "uniqueidentifier", ["'0a000000-0000-0000-0000-000000000001'", "'0A000000-0000-0000-0000-00000000000F'", "'0a000000-0000-0000-0000-000000000003'"], true),
        ("mss", "date", "date", "date", ["'2026-01-31'", "'2026-02-28'", "'1999-12-31'"], false),
        ("mss", "datetime", "datetime", "datetime", ["'2026-01-31T10:11:12.347'", "'2026-02-28T00:00:00'", "'1999-12-31T00:00:00'"], false),
        ("mss", "datetime2", "datetime2(7)", "datetime2(7)", ["'2026-01-31 10:11:12.3456789'", "'2026-02-28'", "'1999-12-31'"], false),
        ("mss", "datetimeoffset", "datetimeoffset", "datetimeoffset", ["'2026-01-31 10:11:12 +02:00'", "'2026-02-28 00:00 +00:00'", "'1999-12-31 00:00 +00:00'"], false),
        ("mss", "binary", "varbinary(16)", "varbinary(16)", ["0x0102", "0x00FF", "0x03"], false)
    ];

    private readonly List<WebApplicationFactory<Program>> _hosts = [];
    private SqlServerTestDatabase? _sqlServer;
    private string _postgreSql = string.Empty;

    internal bool IsAvailable => _hosts.Count == 2;

    public async Task InitializeAsync()
    {
        _sqlServer = await SqlServerTestDatabase.CreateAsync();
        if (!_sqlServer.IsAvailable) // fails instead when the run requires its databases
        {
            return;
        }

        _postgreSql = await PostgresDataSource.CreateAsync("keysettypes", Script("pgs"), "public");
        await using (var connection = new SqlConnection(_sqlServer.ConnectionString))
        {
            await connection.OpenAsync();
            await using var command = new SqlCommand(Script("mss") + AccentScript(), connection);
            await command.ExecuteNonQueryAsync();
        }

        foreach (var maxKeys in new[] { 2000, 0 })
        {
            _hosts.Add(CreateHost(maxKeys));
            await SeedAsync(_hosts[^1]);
        }
    }

    public async Task DisposeAsync()
    {
        foreach (var host in _hosts)
        {
            await host.DisposeAsync();
        }

        NpgsqlConnection.ClearAllPools();
        if (_sqlServer is not null)
        {
            await _sqlServer.DisposeAsync();
        }
    }

    /// <summary>The sorted rows of a statement; <paramref name="plain"/> selects the gateway that never uses key sets.</summary>
    internal async Task<List<string>> RowsAsync(string sql, bool plain)
    {
        using var client = _hosts[plain ? 1 : 0].CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-User-Sid", AliceSid);
        client.DefaultRequestHeaders.Add("X-Test-Roles", "Reader");
        using var response = await client.PostAsJsonAsync("/api/v1/sql", new { sql });
        var text = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, $"{sql}\n{text}");
        using var body = JsonDocument.Parse(text);
        var columns = FederatedVirtualFilterWebApiFixture.ColumnNames(body.RootElement);
        return FederatedVirtualFilterWebApiFixture.RowsOf(body.RootElement)
            .Select(row => string.Join('|', columns.Select(c => row[c]?.ToString() ?? "NULL")))
            .Order(StringComparer.Ordinal).ToList();
    }

    /// <summary>The rows that the last read of the table took from its database, from the audit record of the read.</summary>
    internal async Task<int> RowsOfTheLastReadAsync(string table)
    {
        using var scope = _hosts[0].Services.CreateScope();
        var rows = await scope.ServiceProvider.GetRequiredService<IAuditLogRepository>().QueryAuditLogsAsync(targetTable: table);
        var last = rows.Where(static r => r.DetailsJson.Contains("rowCount", StringComparison.Ordinal)).MaxBy(static r => r.OccurredAt);
        using var details = JsonDocument.Parse(last.ShouldNotBeNull().DetailsJson);
        return details.RootElement.GetProperty("rowCount").GetInt32();
    }

    private static string Schema(string source) => source == "pgs" ? "public" : "dbo";

    /// <summary>Orders 1, 2 and 4 belong to the customers named <c>x</c>, order 3 to another one, order 5 to none; one customer has no key.</summary>
    private static string Script(string source)
    {
        var script = new StringBuilder();
        script.Append(CultureInfo.InvariantCulture, $"CREATE TABLE {Schema(source)}.notes (no int, note varchar(20));\n");
        script.Append(CultureInfo.InvariantCulture, $"INSERT INTO {Schema(source)}.notes VALUES (1, 'n1'), (2, 'n2'), (3, 'n3'), (4, 'n4'), (5, 'n5');\n");
        foreach (var (_, name, _, type, keys, _) in Types.Where(t => t.Source == source))
        {
            script.Append(CultureInfo.InvariantCulture, $"""
                CREATE TABLE {Schema(source)}.customers_{name} (id {type}, name varchar(10));
                CREATE TABLE {Schema(source)}.orders_{name} (no int, customer_id {type});
                INSERT INTO {Schema(source)}.customers_{name} VALUES ({keys[0]}, 'x'), ({keys[1]}, 'x'), ({keys[2]}, 'y'), (NULL, 'x');
                INSERT INTO {Schema(source)}.orders_{name} VALUES (1, {keys[0]}), (2, {keys[1]}), (3, {keys[2]}), (4, {keys[0]}), (5, NULL);

                """);
        }

        return script.ToString();
    }

    /// <summary>
    /// 601 keys, more than one batch holds. Keys 500 and 501, in stored and in sorted order, differ in an accent only, which the collation of the
    /// columns ignores: they would be the last key of the first batch and the first of the second.
    /// </summary>
    private static string AccentScript() => $"""
        CREATE TABLE dbo.customers_accent (id nvarchar(50) COLLATE Latin1_General_CI_AI, name varchar(10));
        CREATE TABLE dbo.orders_accent (no int, customer_id nvarchar(50) COLLATE Latin1_General_CI_AI);
        INSERT INTO dbo.customers_accent VALUES {string.Join(", ", Enumerable.Range(0, 499).Select(static i => $"(N'a{i:D3}', 'x')"))}, (N'éa', 'x'), (N'ea', 'x'),
            {string.Join(", ", Enumerable.Range(0, 100).Select(static i => $"(N'k{i}', 'x')"))};
        INSERT INTO dbo.orders_accent VALUES (1, N'éa'), (2, N'ea'), (3, N'k7'), (4, N'other');
        """;

    private WebApplicationFactory<Program> CreateHost(int maxKeys)
    {
        var governance = GovernanceTestDatabase.Create("Tables");
        return new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Gateway:Authentication:EnableTestAuthHandler", "true");
            b.UseSetting("Gateway:RateLimiting:PreAuthIpRateLimit:PermitLimit", "10000");
            b.UseSetting("Gateway:WebSql:Cost:MaxStatementCost", "10000");
            b.UseSetting("Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxCostPerQuery", "10000");
            b.UseSetting("Gateway:RateLimiting:ClientTiers:TierLimits:Standard:MaxTokensCapacity", "1000000");
            b.UseSetting("Gateway:GovernanceDb:Provider", "PostgreSql");
            b.UseSetting("Gateway:GovernanceDb:ConnectionString", governance);
            b.UseSetting("Gateway:DataSources:Connections:pgs:Provider", "PostgreSql");
            b.UseSetting("Gateway:DataSources:Connections:pgs:DefaultSchema", "public");
            b.UseSetting("Gateway:DataSources:Connections:pgs:ConnectionString", _postgreSql);
            b.UseSetting("Gateway:DataSources:Connections:mss:Provider", "SqlServer");
            b.UseSetting("Gateway:DataSources:Connections:mss:ConnectionString", _sqlServer!.ConnectionString);
            b.UseSetting("Gateway:WebSql:Enabled", "true");
            b.UseSetting("Gateway:WebSql:DefaultDataSourceName", "pgs");
            b.UseSetting("Gateway:WebSql:CrossSource:Enabled", "true");
            b.UseSetting("Gateway:DataSources:Allowlist:0", "pgs");
            b.UseSetting("Gateway:DataSources:Allowlist:1", "mss");
            b.UseSetting("Gateway:WebSql:CrossSource:DynamicKeySet:MaxKeySetKeys", maxKeys.ToString(CultureInfo.InvariantCulture));
            b.UseSetting("Gateway:DuckDbOlap:Enabled", "true");
        });
    }

    private static async Task SeedAsync(WebApplicationFactory<Program> host)
    {
        using var scope = host.Services.CreateScope();
        var repo = scope.ServiceProvider.GetRequiredService<IGovernanceRepository>();
        foreach (var source in new[] { "pgs", "mss" })
        {
            await RegisterAsync(repo, source, "notes", ("no", "int"), ("note", "varchar(20)"));
        }

        foreach (var (source, name, declared, _, _, _) in Types.Append(("mss", "accent", "nvarchar(50)", string.Empty, [], false)))
        {
            await RegisterAsync(repo, source, "customers_" + name, ("id", declared), ("name", "varchar(10)"));
            await RegisterAsync(repo, source, "orders_" + name, ("no", "int"), ("customer_id", declared));
        }
    }

    private static async Task RegisterAsync(IGovernanceRepository repo, string source, string table, params (string Name, string Type)[] columns)
    {
        var id = new TableIdentifier(source, Schema(source), table);
        await repo.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table
            {
                Id = Guid.NewGuid(),
                DisplayName = table,
                TableName = table,
                SchemaName = id.Schema,
                SourceName = source,
                SourceType = source == "pgs" ? "PostgreSql" : "SqlServer",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Identifier = id,
            Columns = columns.Select(static c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
        });
        var metadata = (await repo.GetTableMetadataAsync(id))!;
        await repo.CreateConsentAsync(new Consent
        {
            TableId = metadata.Table.Id,
            TableIdentifier = metadata.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(AliceSid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            ColumnRules = columns.Select(static c => new ConsentColumnRule { ColumnName = c.Name, AccessLevel = ColumnAccessLevel.Clear }).ToList()
        });
    }
}

/// <summary>
/// A join inside a real database returns the same rows whether its second table is read by the keys of the first one or whole, for every key type.
/// </summary>
public sealed class KeySetTypesDatabaseTests(KeySetTypesFixture fixture) : IClassFixture<KeySetTypesFixture>
{
    public static TheoryData<string, string, bool> KeyTypes()
    {
        var cases = new TheoryData<string, string, bool>();
        foreach (var type in KeySetTypesFixture.Types)
        {
            cases.Add(type.Source, type.Name, type.Reduced);
        }

        return cases;
    }

    [RequiresContainerRuntimeTheory]
    [MemberData(nameof(KeyTypes))]
    public async Task JoinOnAKeyOfTheType_ReturnsTheRowsOfThePlainRead(string source, string type, bool reduced)
    {
        if (!fixture.IsAvailable) return;
        var sql = Join(source, type);

        var rows = await fixture.RowsAsync(sql, plain: false);

        rows.Select(static r => r.Split('|')[0]).ShouldBe(["1", "2", "4"]);
        rows.ShouldBe(await fixture.RowsAsync(sql, plain: true));
        // three of the five orders carry a key of a customer named x
        (await fixture.RowsOfTheLastReadAsync($"{source}.{(source == "pgs" ? "public" : "dbo")}.orders_{type}")).ShouldBe(reduced ? 3 : 5);
    }

    [RequiresContainerRuntimeFact]
    public async Task TextKeysThatTheCollationTreatsAsEqual_DoNotRepeatRows()
    {
        if (!fixture.IsAvailable) return;
        var sql = Join("mss", "accent");

        var rows = await fixture.RowsAsync(sql, plain: false);

        rows.ShouldBe(["1|éa|n1", "2|ea|n2", "3|k7|n3"]);
        rows.ShouldBe(await fixture.RowsAsync(sql, plain: true));
    }

    /// <summary>The filter on the customer reduces the orders by keys; the notes of the other source make the statement a federated one.</summary>
    private static string Join(string source, string type)
    {
        var (schema, notes) = source == "pgs" ? ("public", "mss.dbo.notes") : ("dbo", "pgs.public.notes");
        return $"SELECT o.no, o.customer_id, n.note FROM {source}.{schema}.orders_{type} o " +
               $"JOIN {source}.{schema}.customers_{type} c ON o.customer_id = c.id JOIN {notes} n ON n.no = o.no WHERE c.name = 'x'";
    }
}
