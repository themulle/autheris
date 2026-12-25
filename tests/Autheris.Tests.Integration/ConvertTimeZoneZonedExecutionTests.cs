namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Data.SqlClient;
using Npgsql;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #2054: values with time zone in the two-argument form of <c>convert_timezone</c> on a real SQL Server and PostgreSQL. The rows are stored with
/// different offsets, and the PostgreSQL session runs in a zone that is neither UTC nor the target zone. Without Docker the tests return early.
/// </summary>
public sealed class ConvertTimeZoneZonedExecutionTests(ConvertTimeZoneFixture fixture) : IClassFixture<ConvertTimeZoneFixture>
{
    private const string FarZone = "Pacific/Auckland";

    /// <summary>The local day 2026-03-29 in Berlin has 23 hours: 2026-03-28T23:00Z up to 2026-03-29T22:00Z.</summary>
    private static readonly (int Id, int Device, string Ts)[] Readings =
    [
        (1, 1, "2026-03-28 22:59:59 +00:00"), (2, 1, "2026-03-29 00:00:00 +01:00"), (3, 1, "2026-03-29 16:59:59 -05:00"), (4, 1, "2026-03-29 22:00:00 +00:00"),
        (5, 2, "2026-03-29 13:30:00 +05:30"), (6, 2, "2026-03-30 03:59:59 +13:00")
    ];

    internal static string InsertReadings(string table) =>
        $"INSERT INTO {table} (id, device, ts) VALUES " + string.Join(", ", Readings.Select(r => $"({r.Id}, {r.Device}, '{r.Ts}')")) + ";";

    public static TheoryData<TargetSqlDialect> Servers() => new() { TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql };

    private sealed class NoPolicies : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => false;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.DenyAll;

        public bool HasMask(TableIdentity table, string column) => false;

        public MaskSpec GetMask(TableIdentity table, string column) => throw new InvalidOperationException();
    }

    private static CompiledSql Compile(TargetSqlDialect dialect, string sql)
    {
        bool sqlServer = dialect == TargetSqlDialect.SqlServer;
        string schema = sqlServer ? "dbo" : "public", number = sqlServer ? "int" : "integer";
        var none = new NoPolicies();
        return new FastSqlEngine().Compile(sql.AsMemory(), new CompileRequest
        {
            TargetDialect = dialect,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            TimeZoneConversionAvailable = true,
            TranslateTrinoDateFunctions = true,
            Policy = new GovernancePolicy
            {
                RowFilters = none,
                Masks = none,
                Catalog = new InMemoryTableCatalog(
                    [new TableCatalogEntry(new TableIdentity(schema, "readings"), ImmutableArray.Create(
                        new CatalogColumn("id", number), new CatalogColumn("device", number), new CatalogColumn("ts", sqlServer ? "datetimeoffset(3)" : "timestamptz")), 1)], schema)
            }
        }, CancellationToken.None);
    }

    /// <summary>The rows, or null when the database is not available. <paramref name="now"/> replaces the current time of the emitted statement.</summary>
    private async Task<List<object[]>?> RunAsync(TargetSqlDialect dialect, string sql, string zone = FarZone, string? day = null, string? now = null)
    {
        bool sqlServer = dialect == TargetSqlDialect.SqlServer;
        if ((sqlServer ? fixture.Mssql?.IsAvailable : fixture.Pg?.IsAvailable) != true) return null;
        var compiled = Compile(dialect, sql);
        await using DbConnection connection = sqlServer
            ? new SqlConnection(fixture.Mssql!.ConnectionString)
            : new NpgsqlConnection(new NpgsqlConnectionStringBuilder(fixture.Pg!.ConnectionString) { Timezone = zone }.ConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        CompiledSqlBinders.For(dialect).Bind(cmd, compiled, new Dictionary<string, object?> { ["day"] = day });
        if (now is not null)
        {
            string current = sqlServer ? "SYSDATETIMEOFFSET()" : "CURRENT_TIMESTAMP";
            cmd.CommandText.ShouldContain(current);
            cmd.CommandText = cmd.CommandText.Replace(current, $"CAST('{now}' AS {(sqlServer ? "datetimeoffset" : "timestamptz")})", StringComparison.Ordinal);
        }

        await using var reader = await cmd.ExecuteReaderAsync();
        var rows = new List<object[]>();
        while (await reader.ReadAsync())
        {
            var values = new object[reader.FieldCount];
            reader.GetValues(values);
            rows.Add(values);
        }

        return rows;
    }

    private static DateTime At(string text) => DateTime.ParseExact(text, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    [Theory, MemberData(nameof(Servers))]
    public async Task AColumnAnAggregateAndACteColumnGiveTheLocalTime(TargetSqlDialect dialect)
    {
        foreach (string sql in new[]
                 {
                     "SELECT convert_timezone('Europe/Berlin', e.ts) AS t FROM readings e WHERE e.id = 3",
                     "SELECT convert_timezone('Europe/Berlin', MAX(e.ts)) AS t FROM readings e WHERE e.id IN (1, 2, 3)",
                     "WITH x AS (SELECT MAX(e.ts) AS last_ts FROM readings e WHERE e.id IN (1, 2, 3)) SELECT convert_timezone('Europe/Berlin', x.last_ts) AS t FROM x",
                     "SELECT convert_timezone('Europe/Berlin', x.ts) AS t FROM (SELECT e.ts FROM readings e WHERE e.id = 3 UNION SELECT e.ts FROM readings e WHERE e.id = 3) x"
                 })
        {
            if (await RunAsync(dialect, sql) is not { } rows) return;
            rows.Single()[0].ShouldBe(At("2026-03-29 23:59:59"), sql);
        }
    }

    [Theory, MemberData(nameof(Servers))]
    public async Task TheCurrentTimeIsTheLocalTime(TargetSqlDialect dialect)
    {
        if (await RunAsync(dialect, "SELECT convert_timezone('UTC', CURRENT_TIMESTAMP) AS t FROM readings e WHERE e.id = 1") is not { } rows) return;

        ((DateTime)rows.Single()[0]).ShouldBe(DateTime.UtcNow, TimeSpan.FromMinutes(10));
    }

    [Theory, MemberData(nameof(Servers))]
    public async Task ShortlyBeforeLocalMidnightTheDateIsTheLocalOne_OnAServerInAnotherZone(TargetSqlDialect dialect)
    {
        // The shared test server runs in UTC, so its clock is replaced by the value a server in UTC+1 returns ten minutes before midnight in Berlin.
        const string now = "2026-07-14 22:50:00 +01:00";
        const string sql = "SELECT convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS t, CAST(convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS date) AS d FROM readings e WHERE e.id = 1";
        if (await RunAsync(dialect, sql, now: now) is not { } rows) return;

        rows.Single()[0].ShouldBe(At("2026-07-14 23:50:00"));
        (rows.Single()[1] is DateOnly day ? day : DateOnly.FromDateTime((DateTime)rows.Single()[1])).ShouldBe(new DateOnly(2026, 7, 14));
    }

    [Theory, MemberData(nameof(Servers))]
    public async Task OneLocalDayReturnsTheRowsOfThatDay(TargetSqlDialect dialect)
    {
        const string sql = """
            WITH x AS (
              SELECT e.device, COUNT(*) AS n, MAX(e.ts) AS last_ts
              FROM readings e
              WHERE e.ts >= convert_timezone('Europe/Berlin', 'UTC', CAST(__param_day AS timestamp))
                AND e.ts <  convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(__param_day AS timestamp)))
              GROUP BY e.device
            )
            SELECT x.device, x.n, convert_timezone('Europe/Berlin', x.last_ts) AS last_local
            FROM x
            ORDER BY x.device
            """;
        if (await RunAsync(dialect, sql, zone: "UTC", day: "2026-03-29") is not { } rows) return;

        rows.Select(r => (Convert.ToInt32(r[0], CultureInfo.InvariantCulture), Convert.ToInt32(r[1], CultureInfo.InvariantCulture), (DateTime)r[2]))
            .ShouldBe([(1, 2, At("2026-03-29 23:59:59")), (2, 2, At("2026-03-29 16:59:59"))]);
    }

    [Theory, MemberData(nameof(Servers))]
    public async Task OneLocalDayOverTheConvertedColumnDoesNotDependOnTheSession(TargetSqlDialect dialect)
    {
        const string sql = "SELECT e.id FROM readings e WHERE convert_timezone('Europe/Berlin', e.ts) >= CAST(__param_day AS timestamp) " +
            "AND convert_timezone('Europe/Berlin', e.ts) < date_add('day', 1, CAST(__param_day AS timestamp)) ORDER BY e.id";
        if (await RunAsync(dialect, sql, day: "2026-03-29") is not { } rows) return;

        rows.Select(r => Convert.ToInt32(r[0], CultureInfo.InvariantCulture)).ShouldBe([2, 3, 5, 6]);
    }
}
