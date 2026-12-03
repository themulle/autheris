namespace Autheris.Tests.Unit.Olap;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class DuckDbOlapTypeMappingTests
{
    private static DuckDbOlapEngine CreateEngine() =>
        new(new DuckDbOlapOptions { Enabled = true, MaxMemory = "128MB", MaxThreads = 1, QueryTimeoutSeconds = 10 },
            NullLogger<DuckDbOlapEngine>.Instance);

    [Theory]
    [InlineData("interval", "VARCHAR")]
    [InlineData("interval year to month", "VARCHAR")]
    [InlineData("point", "VARCHAR")]
    [InlineData("multipoint", "VARCHAR")]
    [InlineData("bit", "BOOLEAN")]
    [InlineData("bit(1)", "BOOLEAN")]
    [InlineData("datetimeoffset", "TIMESTAMPTZ")]
    [InlineData("datetimeoffset(7)", "TIMESTAMPTZ")]
    [InlineData("timestamptz", "TIMESTAMPTZ")]
    [InlineData("timestamp with time zone", "TIMESTAMPTZ")]
    [InlineData("timestamp(6) with time zone", "TIMESTAMPTZ")]
    [InlineData("timestamp", "TIMESTAMP")]
    [InlineData("int", "BIGINT")]
    [InlineData("integer", "BIGINT")]
    [InlineData("bigint", "BIGINT")]
    [InlineData("smallint", "BIGINT")]
    [InlineData("tinyint", "BIGINT")]
    [InlineData("bytea", "BLOB")]
    [InlineData("byte[]", "BLOB")]
    [InlineData("varbinary(max)", "BLOB")]
    [InlineData("decimal(18,4)", "DECIMAL(38,18)")]
    [InlineData("double precision", "DOUBLE")]
    [InlineData("hierarchyid", "VARCHAR")]
    public void MapDuckDbType_ExtractsNormalizedBaseToken_MapsExplicitly(string dataType, string expectedDuckDbType)
    {
        var column = new TableColumn { ColumnName = "col", DataType = dataType };
        DuckDbOlapEngine.MapDuckDbType(column).ShouldBe(expectedDuckDbType);
    }

    [Fact]
    public async Task ExecuteOlapQueryAsync_StagesIntervalPointBitDatetimeOffsetAndUnknownTypesCleanly()
    {
        using var engine = CreateEngine();
        var table = new TableIdentifier("sales", "public", "events");
        var meta = new TableMetadata
        {
            Identifier = table,
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "duration", DataType = "interval" },
                new TableColumn { ColumnName = "location", DataType = "point" },
                new TableColumn { ColumnName = "multi_loc", DataType = "multipoint" },
                new TableColumn { ColumnName = "is_active", DataType = "bit" },
                new TableColumn { ColumnName = "recorded_at", DataType = "datetimeoffset(7)" },
                new TableColumn { ColumnName = "org_node", DataType = "hierarchyid" }
            ]
        };

        var recordedAt = new DateTimeOffset(2026, 12, 3, 14, 30, 0, TimeSpan.FromHours(2));
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?>
            {
                ["id"] = 1,
                ["duration"] = new TimeSpan(2, 30, 0),
                ["location"] = new PointValue(12.5, 45.25),
                ["multi_loc"] = new PointValue(1.0, 2.0),
                ["is_active"] = true,
                ["recorded_at"] = recordedAt,
                ["org_node"] = new HierarchyStub("/1/2/")
            }
        };

        var source = new OlapTableSource(table, rows, meta, StagingTableName: "events");

        // 1. Selecting unrelated columns must succeed even when interval/point/unknown columns are staged.
        var filtered = await engine.ExecuteOlapQueryAsync(
            new OlapQueryRequest("SELECT id, is_active FROM events WHERE is_active = true", [source]));
        filtered.Rows.Count.ShouldBe(1);
        filtered.Rows[0][0].ShouldBe(1L);
        filtered.Rows[0][1].ShouldBeOfType<bool>().ShouldBeTrue();

        // 2. Selecting all staged columns returns preserved values and stringified unknown/spatial/interval columns.
        var all = await engine.ExecuteOlapQueryAsync(
            new OlapQueryRequest("SELECT id, duration, location, multi_loc, is_active, recorded_at, org_node FROM events", [source]));
        all.Rows.Count.ShouldBe(1);
        all.Rows[0][1].ShouldBe("02:30:00");
        all.Rows[0][2].ShouldBe("(12.5, 45.25)");
        all.Rows[0][3].ShouldBe("(1, 2)");
        all.Rows[0][4].ShouldBeOfType<bool>().ShouldBeTrue();
        all.Rows[0][6].ShouldBe("/1/2/");

        var stagedInstant = all.Rows[0][5];
        stagedInstant.ShouldNotBeNull();
        var dto = stagedInstant switch
        {
            DateTimeOffset d => d,
            DateTime dt => new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc)),
            _ => DateTimeOffset.Parse(stagedInstant.ToString()!, System.Globalization.CultureInfo.InvariantCulture)
        };
        dto.UtcDateTime.ShouldBe(recordedAt.UtcDateTime);
    }

    private sealed record PointValue(double X, double Y)
    {
        public override string ToString() => FormattableString.Invariant($"({X}, {Y})");
    }

    private sealed record HierarchyStub(string Path)
    {
        public override string ToString() => Path;
    }
}
