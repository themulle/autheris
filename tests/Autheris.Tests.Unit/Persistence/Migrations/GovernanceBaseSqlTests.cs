using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

public sealed class GovernanceBaseSqlTests
{
    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_CreatesExactlyTheTablesOfTheV0001Shape(string engine)
    {
        var tables = BaseSqlParser.ParseTables(GovernanceBaseStep.ReadSql(engine)).Select(t => t.Name).ToArray();
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine).Tables.Select(t => t.Name).ToArray();

        tables.Length.ShouldBe(tables.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        tables.Select(t => t.ToLowerInvariant()).Order(StringComparer.Ordinal).ShouldBe(shape.Select(t => t.ToLowerInvariant()).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_ColumnsPerTable_MatchTheV0001ShapeInOrderAndNullability(string engine)
    {
        var parsed = BaseSqlParser.ParseTables(GovernanceBaseStep.ReadSql(engine)).ToDictionary(t => t.Name, StringComparer.OrdinalIgnoreCase);
        var deviations = new List<string>();
        foreach (var table in GovernanceSchemaShapeLoader.LoadEmbedded(engine).Tables)
        {
            if (!parsed.TryGetValue(table.Name, out var actual))
            {
                deviations.Add($"{table.Name}: missing");
                continue;
            }

            var expectedColumns = table.Columns.Select(c => $"{c.Name.ToLowerInvariant()}:{(c.Nullable ? "null" : "notnull")}");
            var actualColumns = actual.Columns.Select(c => $"{c.Name.ToLowerInvariant()}:{(c.Nullable ? "null" : "notnull")}");
            if (!expectedColumns.SequenceEqual(actualColumns))
            {
                deviations.Add(table.Name);
            }
        }

        deviations.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_ContainsNoLegacyOnlyTable(string engine)
    {
        var tables = BaseSqlParser.ParseTables(GovernanceBaseStep.ReadSql(engine)).Select(t => t.Name);

        tables.Where(GovernanceBaseStep.LegacyOnlyTables.Contains).ShouldBeEmpty();
    }

    [Fact]
    public void BaseSql_SqlServerTriggerIsAloneInItsBatch()
    {
        var batches = GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql("sqlserver"));

        var triggerBatches = batches.Where(b => b.Contains("CREATE TRIGGER", StringComparison.OrdinalIgnoreCase)).ToArray();
        triggerBatches.Length.ShouldBe(1);
        triggerBatches[0].ShouldStartWith("CREATE TRIGGER dbo.trg_audit_append_only");
        batches.Count(b => b.Contains("CREATE TABLE", StringComparison.OrdinalIgnoreCase) && b.Contains("CREATE TRIGGER", StringComparison.OrdinalIgnoreCase)).ShouldBe(0);
    }

    [Fact]
    public void BaseSql_PostgreSqlAuditFunctionAndTriggersAreSeparateBatches()
    {
        var batches = GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql("postgresql"));

        batches.Count(b => b.StartsWith("CREATE FUNCTION autheris_audit_append_only", StringComparison.Ordinal)).ShouldBe(1);
        batches.Count(b => b.StartsWith("CREATE TRIGGER trg_audit_append_only_row", StringComparison.Ordinal)).ShouldBe(1);
        batches.Count(b => b.StartsWith("CREATE TRIGGER trg_audit_append_only_trunc", StringComparison.Ordinal)).ShouldBe(1);
        batches.Count(b => b.Contains("CREATE FUNCTION", StringComparison.Ordinal) && b.Contains("CREATE TRIGGER", StringComparison.Ordinal)).ShouldBe(0);
        batches.Count(b => b.Split("CREATE TRIGGER", StringSplitOptions.None).Length > 2).ShouldBe(0);
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseStep_ChecksumCoversNormalizedText_AndCrLfEqualsLf(string engine)
    {
        var sql = GovernanceBaseStep.ReadSql(engine);
        var step = GovernanceBaseStep.Load(engine);

        step.Version.ShouldBe(1);
        step.Name.ShouldBe("governance_base_v2");
        step.Checksum.ShouldBe(SqlMigrationStep.ComputeChecksum(engine, 1, "governance_base_v2", sql));
        sql.ShouldNotContain('\r');
        GovernanceBaseStep.ComputeChecksum(engine, SqlMigrationStep.Normalize(sql.Replace("\n", "\r\n", StringComparison.Ordinal))).ShouldBe(step.Checksum);
        GovernanceBaseStep.ComputeChecksum(engine, SqlMigrationStep.Normalize("﻿" + sql)).ShouldBe(step.Checksum);
        GovernanceBaseStep.ComputeChecksum(engine, sql + " ").ShouldNotBe(step.Checksum);
        step.Checksum.ShouldNotBe(MigrationStep.ComputeChecksum($"{engine}:0001:baseline_governance_schema:v1"));
    }
}
