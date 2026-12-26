using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>Issue #388: step checksum bytes (I388-SC-01), step lint (I388-SC-07) and the step file loader.</summary>
[Trait("Category", "Security")]
public sealed class StepSqlLintTests
{
    private const string EmptyDelta = "{\"ops\":[]}";

    [Fact]
    public void StepChecksum_CoversExecutedBytes_AndChangesWhenSqlChanges()
    {
        var a = SqlMigrationStep.Parse("sqlite", 2, "add_x", "-- guard: SELECT 0\nCREATE TABLE X (a TEXT);", EmptyDelta);
        var b = SqlMigrationStep.Parse("sqlite", 2, "add_x", "-- guard: SELECT 0\nCREATE TABLE X (b TEXT);", EmptyDelta);
        var header = SqlMigrationStep.Parse("sqlite", 2, "add_x", "-- guard: SELECT 1\nCREATE TABLE X (a TEXT);", EmptyDelta);

        a.Checksum.ShouldBe(SqlMigrationStep.ComputeChecksum("sqlite", 2, "add_x", a.Sql));
        a.Checksum.ShouldNotBe(b.Checksum);
        a.Checksum.ShouldNotBe(header.Checksum, "the header lines are inside the hashed bytes");
        a.Checksum.ShouldBe(a.Checksum.ToLowerInvariant());
        a.Batches.ShouldHaveSingleItem().ShouldBe(a.Sql, "the executed text is the hashed text");
        SqlMigrationStep.Parse("postgresql", 2, "add_x", "CREATE TABLE X (a TEXT);", EmptyDelta).Checksum
            .ShouldNotBe(SqlMigrationStep.Parse("sqlite", 2, "add_x", "CREATE TABLE X (a TEXT);", EmptyDelta).Checksum);
    }

    [Fact]
    public void StepChecksum_IsLineEndingAndBomInvariant()
    {
        var lf = SqlMigrationStep.Parse("sqlite", 2, "add_x", "CREATE TABLE X (a TEXT);\nCREATE INDEX IX_X ON X (a);\n", EmptyDelta);
        var crlf = SqlMigrationStep.Parse("sqlite", 2, "add_x", "﻿CREATE TABLE X (a TEXT);\r\nCREATE INDEX IX_X ON X (a);\r\n", EmptyDelta);

        crlf.Checksum.ShouldBe(lf.Checksum);
        crlf.Sql.ShouldBe(lf.Sql);
    }

    [Fact]
    public void SqlServerBatches_AreSplitOnTheBatchMarker()
    {
        var step = SqlMigrationStep.Parse("sqlserver", 2, "add_x", "CREATE TABLE X (a INT);\n-- batch\nCREATE INDEX IX_X ON X (a);\n", EmptyDelta);

        step.Batches.Count.ShouldBe(2);
    }

    [Theory]
    [InlineData("A1;\n-- batch\nB1;\n-- batch\nC1;\n")]
    [InlineData("A1;\r\n-- batch\r\nB1;\r\n-- batch\r\nC1;\r\n")]
    [InlineData("A1;\n  -- BATCH  \nB1;\n\t-- Batch\nC1;")]
    [InlineData("-- header comment\nA1;\n-- batch\nB1;\n-- batch\n\n-- batch\nC1;\n-- batch\n")]
    public void SqlServerBatches_SplitDeterministically_AndNeverYieldEmptyOrMarkerBatches(string text)
    {
        var step = SqlMigrationStep.Parse("sqlserver", 2, "add_x", text, EmptyDelta);

        step.Batches.Count.ShouldBe(3);
        step.Batches.ShouldAllBe(b => b.Length > 0 && !b.Contains("batch", StringComparison.OrdinalIgnoreCase) || b.StartsWith("-- header", StringComparison.Ordinal));
        step.Batches.Select(b => b.Split('\n')[^1].Trim()).ShouldBe(["A1;", "B1;", "C1;"]);
        SqlMigrationStep.Parse("sqlserver", 2, "add_x", text, EmptyDelta).Batches.ShouldBe(step.Batches);
    }

    [Fact]
    public void SqlServerBatches_MarkerInsideALine_IsNotASplit()
    {
        var step = SqlMigrationStep.Parse("sqlserver", 2, "add_x", "SELECT 1; -- batch\nSELECT 2;\n", EmptyDelta);

        step.Batches.ShouldHaveSingleItem();
    }

    [Fact]
    public void PostgreSqlSteps_AreNeverSplit()
    {
        var step = SqlMigrationStep.Parse("postgresql", 2, "add_x", "SELECT 1;\n-- batch\nSELECT 2;\n", EmptyDelta);

        step.Batches.ShouldHaveSingleItem().ShouldBe(step.Sql);
    }

    [Theory]
    [InlineData("TRUNCATE TABLE X;")]
    [InlineData("truncate  table [dbo].[X];")]
    [InlineData("CREATE INDEX CONCURRENTLY IX ON X (a);")]
    [InlineData("ALTER TABLE X DISABLE TRIGGER ALL;")]
    [InlineData("DROP TRIGGER \"trg_x\";")]
    [InlineData("GRANT SELECT ON X TO app;")]
    [InlineData("REVOKE ALL ON X FROM app;")]
    [InlineData("CREATE ROLE evil;")]
    [InlineData("ALTER LOGIN [sa] DISABLE;")]
    [InlineData("ALTER TABLE X OWNER TO evil;")]
    [InlineData("SET ROLE evil;")]
    [InlineData("CREATE EXTENSION dblink;")]
    [InlineData("COPY X FROM '/etc/passwd';")]
    [InlineData("EXEC xp_cmdshell 'dir';")]
    [InlineData("EXEC('DROP TABLE X')")]
    [InlineData("EXECUTE sp_executesql N'DROP TABLE X';")]
    [InlineData("PREPARE p AS SELECT 1;")]
    [InlineData("DO $$ BEGIN PERFORM 1; END $$;")]
    [InlineData("ATTACH DATABASE 'x.db' AS evil;")]
    [InlineData("PRAGMA writable_schema = 1;")]
    [InlineData("DELETE FROM \"autheris_schema_migrations\";")]
    [InlineData("INSERT INTO [dbo].[autheris_schema_migrations] VALUES (9);")]
    [InlineData("BEGIN;\nCREATE TABLE X (a INT);\nCOMMIT;")]
    [InlineData("CREATE TABLE X (a INT); ROLLBACK;")]
    [InlineData("/* TRUNCATE */ CREATE TABLE X (a INT); TRUNCATE\n-- c\nTABLE X;")]
    [InlineData("UPDATE AUDIT_LOG_ENTRIES SET a = 1;")]
    [InlineData("-- phase3: I388-SC-06\nDELETE FROM public.\"AUDIT_LOG_ENTRIES\";")]
    [InlineData("CREATE INDEX IX_A ON AUDIT_LOG_ENTRIES (a);")]
    [InlineData("-- phase3: I388-SC-06\nALTER TABLE AUDIT_LOG_ENTRIES ADD CONSTRAINT ck CHECK (a > 0);")]
    [InlineData("ALTER TABLE AUDIT_LOG_ENTRIES ADD COLUMN extra TEXT;")]
    [InlineData("DROP TABLE audit_purge_checkpoints;")]
    [InlineData("UPDATE CONSENTS SET tenant_id = 'x';")]
    [InlineData("-- phase3: not a marker!\nSELECT 1;")]
    [InlineData("DECLARE @n sysname = N'x';\nEXEC(N'ALTER TABLE dbo.AUDIT_LOG_ENTRIES DROP CONSTRAINT ' + QUOTENAME(@n));")]
    [InlineData("-- phase3: I388-SC-06\nEXEC(N'DROP TABLE dbo.CONSENTS; ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n));")]
    [InlineData("-- phase3: I388-SC-06\nEXEC(N'ALTER TABLE dbo.CONSENTS ADD x INT; --' + QUOTENAME(@n));")]
    [InlineData("-- phase3: I388-SC-06\nEXEC(N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + @n);")]
    [InlineData("-- phase3: I388-SC-06\nEXEC(@sql);")]
    [InlineData("DECLARE @n sysname = N'df_x';\nEXEC(N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n));")]
    [InlineData("DECLARE @n sysname = (SELECT name FROM sys.objects);\nEXEC(N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n));")]
    [InlineData("DECLARE @a sysname = (SELECT dc.name FROM sys.default_constraints dc);\nEXEC(N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@b));")]
    [InlineData("DECLARE @n sysname = (SELECT dc.name FROM sys.default_constraints dc);\nDECLARE @s NVARCHAR(MAX) = N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n);\nEXEC(@other);")]
    [InlineData("DECLARE @n sysname = N'df_x';\nDECLARE @s NVARCHAR(MAX) = N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n);\nEXEC(@s);")]
    [InlineData("DECLARE @n sysname = (SELECT dc.name FROM sys.default_constraints dc);\nDECLARE @s NVARCHAR(MAX) = N'ALTER TABLE dbo.CONSENTS ADD x INT; --' + QUOTENAME(@n);\nEXEC(@s);")]
    [InlineData("-- DECLARE @n sysname = (SELECT dc.name FROM sys.default_constraints dc);\nEXEC(N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n));")]
    public void StepLint_RejectsForbiddenAndDynamicSql_QuotedAndCommented(string sql)
    {
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Parse("postgresql", 2, "bad_step", sql, EmptyDelta))
            .Message.ShouldContain("step lint");
    }

    [Theory]
    [InlineData("-- guard: UPDATE X SET a = 1")]
    [InlineData("-- guard: SELECT 1; DROP TABLE X")]
    [InlineData("-- guard: DELETE FROM X")]
    [InlineData("-- guard: SELECT 1 FROM autheris_schema_migrations")]
    public void StepLint_RejectsGuardThatIsNotASingleSelect(string header)
    {
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Parse("sqlite", 2, "bad_guard", header + "\nCREATE TABLE X (a INT);", EmptyDelta))
            .Message.ShouldContain("step lint");
    }

    [Theory]
    [InlineData("CREATE TABLE IF NOT EXISTS X (a TEXT);\nCREATE INDEX IF NOT EXISTS IX_X ON X (a);")]
    [InlineData("-- guard: SELECT COUNT(*) FROM pragma_table_info('X') WHERE name = 'b'\nALTER TABLE X ADD COLUMN b TEXT;")]
    [InlineData("-- phase3: I388-SC-06\nALTER TABLE audit_log_entries ALTER COLUMN tenant_id DROP DEFAULT;")]
    [InlineData("-- phase3: I388-SC-06\nALTER TABLE [dbo].[AUDIT_LOG_ENTRIES] ADD note NVARCHAR(10) NULL;")]
    [InlineData("-- phase3: I388-SC-14\nUPDATE CONSENTS SET tenant_id = 'a' WHERE tenant_id = 'b';")]
    [InlineData("INSERT INTO X (a) VALUES ('copy exec truncate');")]
    [InlineData("-- phase3: I388-SC-06\nDECLARE @n sysname = (SELECT dc.name FROM sys.default_constraints dc WHERE dc.parent_object_id = OBJECT_ID(N'dbo.CONSENTS'));\nDECLARE @s NVARCHAR(MAX) = N'ALTER TABLE dbo.AUDIT_LOG_ENTRIES DROP CONSTRAINT ' + QUOTENAME(@n);\nIF @n IS NOT NULL EXEC(@s);")]
    [InlineData("DECLARE @n sysname = (SELECT dc.name FROM sys.default_constraints dc WHERE dc.parent_object_id = OBJECT_ID(N'dbo.CONSENTS'));\nDECLARE @s NVARCHAR(MAX) = N'ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ' + QUOTENAME(@n);\nEXEC(@s);")]
    public void StepLint_AcceptsPlainDdlAndMarkedAuditForms(string sql)
    {
        var step = SqlMigrationStep.Parse("postgresql", 2, "ok_step", sql, EmptyDelta);

        step.Sql.ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public void StepLoader_FailsClosedOnMissingDeltaOrBadName()
    {
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Load("sqlite", ["0002_a.sql"], _ => "CREATE TABLE A (x INT);"));
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Load("sqlite", ["0002_a.shape.json"], _ => EmptyDelta));
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Load("sqlite", ["2_a.sql", "2_a.shape.json"], f => f.EndsWith(".sql", StringComparison.Ordinal) ? "CREATE TABLE A (x INT);" : EmptyDelta));
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Load("sqlite", ["0001_a.sql", "0001_a.shape.json"], f => f.EndsWith(".sql", StringComparison.Ordinal) ? "CREATE TABLE A (x INT);" : EmptyDelta));
        SqlMigrationStep.Load("sqlite", ["0002_a.sql", "0002_a.shape.json"], f => f.EndsWith(".sql", StringComparison.Ordinal) ? "CREATE TABLE A (x INT);" : EmptyDelta)
            .ShouldHaveSingleItem().Name.ShouldBe("a");
    }

    [Fact]
    public void EmbeddedResourceMap_AcceptsBothPathSeparators_AndFailsClosedOnDuplicates()
    {
        // A Windows build names the resources "governance-step.postgresql\0002_a.sql", a Linux build "governance-step.postgresql/0002_a.sql".
        var map = SqlMigrationStep.MapEmbeddedResources("postgresql",
        [
            "governance-step.postgresql\\0002_a.sql",
            "governance-step.postgresql/0002_a.shape.json",
            "governance-step.sqlserver\\0002_a.sql",
            "governance-shape.postgresql.v0001.json"
        ]);

        map.Keys.OrderBy(k => k, StringComparer.Ordinal).ShouldBe(["0002_a.shape.json", "0002_a.sql"]);
        map["0002_a.sql"].ShouldBe("governance-step.postgresql\\0002_a.sql");

        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.MapEmbeddedResources("postgresql",
            ["governance-step.postgresql\\0002_a.sql", "governance-step.postgresql/0002_a.sql"]));
    }

    [Fact]
    public void ShippedCatalogues_HoldContiguousForwardStepsAfterTheRebaseline()
    {
        // The base is version 0001; forward steps start at 0002 without gaps and both engines ship the same (version, name) pairs.
        var postgres = SqlMigrationStep.LoadEmbedded("postgresql").Select(static s => (s.Version, s.Name)).ToList();
        var sqlServer = SqlMigrationStep.LoadEmbedded("sqlserver").Select(static s => (s.Version, s.Name)).ToList();

        postgres.Select(static s => s.Version).ShouldBe(Enumerable.Range(2, postgres.Count));
        sqlServer.ShouldBe(postgres);
    }

    [Theory]
    [InlineData("-- min-compatible-version: 0008 (adds a nullable column that older builds do not read)", 8)]
    [InlineData("-- min-compatible-version: 0013 (brings a restriction that older builds do not enforce)", 13)]
    public void CompatibilityHeader_StatesTheLowestVersionThatMayKeepServing(string header, int expected)
    {
        var step = SqlMigrationStep.Parse("postgresql", 13, "new_step", header + "\nCREATE TABLE X (a INT);", EmptyDelta);

        step.MinCompatibleVersion.ShouldBe(expected);
        step.ToMigrationStep().MinCompatibleVersion.ShouldBe(expected);
        step.ToMigrationStep().CompatibilityReason!.ShouldBe(header[(header.IndexOf('(') + 1)..^1]);
    }

    [Theory]
    [InlineData("CREATE TABLE X (a INT);", "needs a '-- min-compatible-version")]
    [InlineData("-- min-compatible-version: 0012\nCREATE TABLE X (a INT);", "must read NNNN (reason)")]
    [InlineData("-- min-compatible-version: 0012 ()\nCREATE TABLE X (a INT);", "must read NNNN (reason)")]
    [InlineData("-- min-compatible-version: additive\nCREATE TABLE X (a INT);", "must read NNNN (reason)")]
    [InlineData("-- min-compatible-version: 0014 (later than the step)\nCREATE TABLE X (a INT);", "must name a step from 0001 up to the step itself")]
    [InlineData("-- min-compatible-version: 0000 (no such step)\nCREATE TABLE X (a INT);", "must name a step from 0001 up to the step itself")]
    [InlineData("CREATE TABLE X (a INT);\n-- min-compatible-version: 0012 (not in the header)", "needs a '-- min-compatible-version")]
    public void NewStep_WithoutAUsableCompatibilityHeader_IsRefused(string sql, string violation) =>
        Should.Throw<InvalidOperationException>(() => SqlMigrationStep.Parse("postgresql", 13, "new_step", sql, EmptyDelta)).Message.ShouldContain(violation);

    /// <summary>What a replica asks the history for: the highest value of the steps it does not know. One additive step must not hide another.</summary>
    [Theory]
    [InlineData(7, false)] // 0008 brings a rule
    [InlineData(8, true)]
    [InlineData(9, true)]
    [InlineData(10, true)] // does not know two additive steps
    [InlineData(11, true)]
    public void Replica_SeveralAdditiveStepsBehind_MayKeepServing(int known, bool compatible)
    {
        var steps = SqlMigrationStep.LoadEmbedded("postgresql").Where(static s => s.Version <= 12).ToList();

        var required = steps.Where(s => s.Version > known).Max(static s => s.MinCompatibleVersion ?? s.Version);

        (required <= known).ShouldBe(compatible);
    }

    [Fact]
    public void ShippedCatalogues_StateTheSameCompatibilityOnBothEngines()
    {
        var postgres = SqlMigrationStep.LoadEmbedded("postgresql").ToDictionary(static s => s.Version, static s => s.MinCompatibleVersion);

        SqlMigrationStep.LoadEmbedded("sqlserver").ShouldAllBe(s => s.MinCompatibleVersion == postgres[s.Version]);
        postgres.Where(static p => p.Key > 7).ShouldAllBe(static p => p.Value != null && p.Value <= p.Key);
        postgres[8].ShouldBe(8, "older builds do not know why a column is clear");
        postgres[7].ShouldBeNull("steps from before the statement stay incompatible with every older build");
    }
}
