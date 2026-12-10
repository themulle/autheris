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

        // The audit trigger plus the append-only triggers of the ledgers; each one alone in its batch.
        var triggerBatches = batches.Where(b => b.Contains("CREATE TRIGGER", StringComparison.OrdinalIgnoreCase)).ToArray();
        triggerBatches.Length.ShouldBe(4);
        triggerBatches.ShouldAllBe(b => b.StartsWith("CREATE TRIGGER dbo.trg_", StringComparison.Ordinal));
        triggerBatches.ShouldAllBe(b => b.Split("CREATE TRIGGER", StringSplitOptions.None).Length == 2);
        triggerBatches.Count(b => b.StartsWith("CREATE TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES", StringComparison.Ordinal)).ShouldBe(1);
        batches.Count(b => b.StartsWith("CREATE PROCEDURE dbo.autheris_audit_purge_batch", StringComparison.Ordinal)).ShouldBe(1);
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
        step.Name.ShouldBe("governance_base_v3");
        step.Checksum.ShouldBe(SqlMigrationStep.ComputeChecksum(engine, 1, "governance_base_v3", sql));
        sql.ShouldNotContain('\r');
        GovernanceBaseStep.ComputeChecksum(engine, SqlMigrationStep.Normalize(sql.Replace("\n", "\r\n", StringComparison.Ordinal))).ShouldBe(step.Checksum);
        GovernanceBaseStep.ComputeChecksum(engine, SqlMigrationStep.Normalize("﻿" + sql)).ShouldBe(step.Checksum);
        GovernanceBaseStep.ComputeChecksum(engine, sql + " ").ShouldNotBe(step.Checksum);
        step.Checksum.ShouldNotBe(MigrationStep.ComputeChecksum($"{engine}:0001:baseline_governance_schema:v1"));
    }

    [Fact]
    public void BaseSql_PostgreSql_QuotesColumnsNamedLikeReservedKeywords()
    {
        // PostgreSQL rejects reserved keywords as bare column names (for example "collation"); the base runs as one transaction, so a
        // single bare keyword fails the whole base on a fresh database.
        string[] reserved = ["all", "analyse", "analyze", "and", "any", "array", "as", "asc", "both", "case", "cast", "check", "collate", "collation", "column", "constraint", "create", "current_date", "current_role", "current_time", "current_timestamp", "current_user", "default", "deferrable", "desc", "distinct", "do", "else", "end", "except", "false", "fetch", "for", "foreign", "from", "grant", "group", "having", "in", "initially", "intersect", "into", "lateral", "leading", "limit", "localtime", "localtimestamp", "not", "null", "offset", "on", "only", "or", "order", "placing", "primary", "references", "returning", "select", "session_user", "some", "symmetric", "table", "then", "to", "trailing", "true", "union", "unique", "user", "using", "variadic", "when", "where", "window", "with"];
        var sql = BaseSqlParser.StripComments(GovernanceBaseStep.ReadSql("postgresql"));
        var bare = System.Text.RegularExpressions.Regex.Matches(sql, @"^\s+([a-z_]+)\s+(?:TEXT|INTEGER|BIGINT|SMALLINT|BOOLEAN|VARCHAR|NUMERIC|TIMESTAMP|TIMESTAMPTZ|DOUBLE|REAL|BYTEA|JSONB|JSON|DATE|UUID)\b", System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            .Select(m => m.Groups[1].Value.ToLowerInvariant())
            .Where(name => reserved.Contains(name))
            .Distinct()
            .ToArray();

        bare.ShouldBeEmpty();
    }
}
