namespace Autheris.Tests.Integration.Olap;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Caching.TableCache.Storage;
using DuckDB.NET.Data;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>Issue #2054: a DuckDB session of the gateway runs in UTC, whatever the zone of the host is.</summary>
public sealed class DuckDbSessionZoneTests
{
    private static object? Scalar(System.Data.Common.DbConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar();
    }

    [Fact]
    public void TheSetupReplacesTheZoneTheSessionStartedWith()
    {
        using var connection = new DuckDBConnection("DataSource=:memory:");
        connection.Open();
        const string cast = "SELECT CAST(TIMESTAMPTZ '2026-07-01 22:30:00+00' AS TIMESTAMP)";
        Scalar(connection, "SET TimeZone = 'Pacific/Auckland'");
        Scalar(connection, cast).ShouldBe(new DateTime(2026, 7, 2, 10, 30, 0));

        Scalar(connection, DuckDbOlapEngine.BuildSetupSql(Path.GetTempPath().Replace('\\', '/'), "256MB", "256MB", 1));

        Scalar(connection, cast).ShouldBe(new DateTime(2026, 7, 1, 22, 30, 0));
        Scalar(connection, "SELECT CAST(date_trunc('day', TIMESTAMPTZ '2026-07-01 22:30:00+00') AS TIMESTAMP)").ShouldBe(new DateTime(2026, 7, 1));
        Convert.ToInt32(Scalar(connection, "SELECT EXTRACT(HOUR FROM TIMESTAMPTZ '2026-07-01 22:30:00+00')")).ShouldBe(22);
        Convert.ToBoolean(Scalar(connection, "SELECT current_date = CAST(timezone('UTC', now()) AS DATE) AND CAST(CURRENT_TIMESTAMP AS TIMESTAMP) = timezone('UTC', CURRENT_TIMESTAMP)")).ShouldBeTrue();
        Should.Throw<DuckDBException>(() => Scalar(connection, "SET TimeZone = 'Pacific/Auckland'"));
    }

    [Fact]
    public async Task StagedInstantsReadAsUtc()
    {
        var instant = new DateTimeOffset(2026, 7, 2, 0, 30, 0, TimeSpan.FromHours(2));
        var table = new TableIdentifier("sales", "public", "items");
        var meta = new TableMetadata
        {
            Identifier = table,
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "ts", DataType = "timestamptz" }]
        };
        // SQL Server delivers an instant as DateTimeOffset, PostgreSQL as a UTC DateTime.
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["ts"] = instant },
            new Dictionary<string, object?> { ["id"] = 2, ["ts"] = instant.UtcDateTime }
        };
        var engine = new DuckDbOlapEngine(new DuckDbOlapOptions { Enabled = true, MaxMemory = "256MB" }, NullLogger<DuckDbOlapEngine>.Instance);

        var result = await engine.ExecuteOlapQueryAsync(new OlapQueryRequest(
            "SELECT CAST(ts AS TIMESTAMP) AS wall FROM items ORDER BY id", [new OlapTableSource(table, rows, meta)]));

        result.Rows.Select(r => r[0]).ShouldBe([instant.UtcDateTime, instant.UtcDateTime]);
    }

    [Fact]
    public async Task ReadersOfTheTableCacheRunInUtc()
    {
        using var pool = new DuckDbConnectionPool("DataSource=:memory:", "SELECT 1;");
        var reader = await pool.LeaseReaderAsync();

        Scalar(reader, "SELECT current_setting('TimeZone')").ShouldBe("UTC");
        pool.ReturnReader(reader);
    }
}
