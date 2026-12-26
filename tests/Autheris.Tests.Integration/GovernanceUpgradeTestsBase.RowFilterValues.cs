namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

public abstract partial class GovernanceUpgradeTestsBase
{
    /// <summary>A stored value per rule: column type, operator, value, effect.</summary>
    private static readonly (string Type, string Operator, string Json, string Effect)[] StoredFilterValues =
    [
        ("date", "GTE", "\"2024-10-01\"", "ALLOW"), ("date", "GTE", "\"20241001\"", "ALLOW"), ("date", "EQ", "\"2024-10-01T00:00:00\"", "ALLOW"),
        ("date", "EQ", "\"31.12.2024\"", "ALLOW"), ("date", "EQ", "20241001", "ALLOW"), ("date", "EQ", "\"2024-10-01T08:00:00\"", "ALLOW"),
        ("timestamp", "LT", "\"2025-02-01T00:00:00\"", "ALLOW"), ("timestamp", "LT", "\"2025-02-01 08:00:00Z\"", "ALLOW"), ("timestamp", "LT", "\"2025-02-01T00:00:00+02:00\"", "ALLOW"),
        ("timestamptz", "LT", "\"2025-02-01T00:00:00+02:00\"", "ALLOW"), ("timestamp", "LT", "\"yesterday\"", "ALLOW"),
        ("uuid", "IN", "[\"6f9619ff-8b86-d011-b42d-00cf4fc964ff\"]", "ALLOW"), ("uuid", "EQ", "\"{6f9619ff-8b86-d011-b42d-00cf4fc964ff}\"", "ALLOW"),
        ("bit", "EQ", "\"true\"", "ALLOW"), ("bit", "EQ", "1", "ALLOW"), ("bit", "EQ", "\"1\"", "ALLOW"),
        ("int", "EQ", "\"5\"", "ALLOW"), ("decimal(18,2)", "LT", "\"1,000\"", "ALLOW"), ("int", "IN", "[1, 2]", "DENY"),
        ("varchar(20)", "EQ", "5", "ALLOW"), ("varchar(20)", "IN", "[5, 6]", "ALLOW"), ("varchar(20)", "GTE", "\"1000\"", "DENY"),
        ("varchar(20)", "GTE", "1000", "ALLOW"), ("varchar(20)", "NEQ", "5", "ALLOW"), ("varchar(20)", "EQ", "5", "DENY"), ("varchar(20)", "IN", "[\"a\", 5]", "DENY"),
    ];

    /// <summary>The query of runbook section 4.ak8 runs on the schema of 3.4.0 and lists exactly the values that a decision refuses.</summary>
    [Fact]
    public Task RunbookQuery_ListsTheRowFilterValuesThatDoNotFit_OnThePreviousSchema() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        var version = SqlMigrationStep.LoadEmbedded(Engine).Single(s => s.Name == ClearOriginStep).Version;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: version - 1);
        await ExecAsync(cs, "INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('t2066', 'Database', 'src', 'sch', 'tbl', 'tbl', 1)");
        var expected = new List<string>();
        for (var i = 0; i < StoredFilterValues.Length; i++)
        {
            var (type, op, json, effect) = StoredFilterValues[i];
            await ExecAsync(cs, $"INSERT INTO TABLE_COLUMNS (id, table_id, column_name, data_type) VALUES ('col-{i}', 't2066', 'c{i}', '{type}')");
            await ExecAsync(cs, "INSERT INTO CONSENTS (id, table_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked) " +
                $"VALUES ('g{i:00}', 't2066', '{effect}', 'USER', 'u-{i}', '2026-01-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00', 0)");
            await ExecAsync(cs, "INSERT INTO CONSENT_ROW_FILTERS (id, consent_id, filter_group, table_column_id, column_name, operator, value_type, value_json, value_source, filter_type) " +
                $"VALUES ('f-{i}', 'g{i:00}', 1, 'col-{i}', 'c{i}', '{op}', 'string', '{json}', 'LITERAL', 0)");
            var table = new TableMetadata { Table = new Table { SourceType = "PostgreSql" }, Identifier = new TableIdentifier("src", "sch", "tbl"), Columns = [new TableColumn { ColumnName = "c" + i, DataType = type }] };
            if (!ColumnTypedRowPolicies.Fits(new ConsentRowFilter { ColumnName = "c" + i, Operator = op, ValueJson = json }, table, effect == "DENY"))
            {
                expected.Add($"g{i:00}");
            }
        }

        expected.Count.ShouldBe(12);
        var query = RunbookQuery("4.ak8", string.Equals(Engine, "SqlServer", StringComparison.OrdinalIgnoreCase) ? 1 : 0);
        (await CountAsync(cs, $"SELECT COUNT(*) FROM ({query}) q")).ShouldBe(expected.Count);
        foreach (var id in expected)
        {
            (await CountAsync(cs, $"SELECT COUNT(*) FROM ({query}) q WHERE q.id = '{id}'")).ShouldBe(1, $"{id}: {StoredFilterValues[int.Parse(id[1..], System.Globalization.CultureInfo.InvariantCulture)]}");
        }
    });
}
