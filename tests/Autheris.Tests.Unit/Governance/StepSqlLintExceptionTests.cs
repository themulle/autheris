using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>
/// Issue #1785 (DB-13): the reviewed lint exceptions. Online index steps (one non-transactional index build, the only place for
/// CONCURRENTLY) and, behind a phase3 marker, index DDL on the audit table and the definition of the audit routines, whose bodies stay linted.
/// </summary>
[Trait("Category", "Security")]
public sealed class StepSqlLintExceptionTests
{
    private const string EmptyDelta = "{\"ops\":[]}";

    private static SqlMigrationStep Parse(string engine, string sql) => SqlMigrationStep.Parse(engine, 2, "step", sql, EmptyDelta);

    private static void Rejected(string engine, string sql) =>
        Should.Throw<InvalidOperationException>(() => Parse(engine, sql)).Message.ShouldContain("step lint");

    [Theory]
    [InlineData("postgresql", "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON consents (tenant_id);")]
    [InlineData("postgresql", "-- online-index: ix_b\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON consents (tenant_id);")]
    [InlineData("sqlserver", "-- guard: SELECT 1\nCREATE INDEX CONCURRENTLY ix_a ON consents (tenant_id);")]
    [InlineData("postgresql", "CREATE TABLE x (a INT); DROP INDEX CONCURRENTLY ix_a;")]
    public void Concurrently_OutsideOnlineIndexStep_IsRejected(string engine, string sql) => Rejected(engine, sql);

    [Theory]
    [InlineData("-- online-index: ix_consents_valid_to\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_consents_valid_to ON consents (valid_to) WHERE is_revoked = 0;")]
    [InlineData("-- online-index: ux_a\n-- guard: SELECT 0\nCREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS \"UX_A\" ON public.consents USING btree (tenant_id, id);")]
    public void OnlineIndexStep_PostgreSql_IsAccepted_AndRunsWithoutTransaction(string sql)
    {
        var step = Parse("postgresql", sql);

        step.OnlineIndex.ShouldNotBeNull();
        step.ToMigrationStep().Transactional.ShouldBeFalse();
        step.Batches.ShouldHaveSingleItem();
    }

    [Fact]
    public void OnlineIndexStep_SqlServer_IsAccepted_WithGuard_AndRunsWithoutTransaction()
    {
        var step = Parse(
            "sqlserver",
            "-- online-index: IX_CONSENTS_VALID_TO\n-- guard: SELECT COUNT(*) FROM sys.indexes WHERE name = N'IX_CONSENTS_VALID_TO'\n" +
            "CREATE NONCLUSTERED INDEX IX_CONSENTS_VALID_TO ON dbo.CONSENTS (valid_to) WHERE is_revoked = 0 WITH (ONLINE = ON);");

        step.ToMigrationStep().Transactional.ShouldBeFalse();
        Parse("sqlserver", "CREATE TABLE X (a INT);").ToMigrationStep().Transactional.ShouldBeTrue("ordinary steps stay transactional");
    }

    [Theory]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON consents (a);\nCREATE TABLE x (a INT);")]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON consents (a);\nDROP INDEX ix_b;")]
    [InlineData("sqlserver", "-- online-index: IX_A\n-- guard: SELECT 1\nCREATE INDEX IX_A ON dbo.CONSENTS (a);\n-- batch\nDROP INDEX IX_B ON dbo.CONSENTS;")]
    public void OnlineIndexStep_WithSecondStatement_IsRejected(string engine, string sql) => Rejected(engine, sql);

    [Theory]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX ix_a ON consents (a);")]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX CONCURRENTLY ix_a ON consents (a);")]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_other ON consents (a);")]
    [InlineData("postgresql", "-- online-index: ix_a\nALTER TABLE consents ADD COLUMN a INT;")]
    [InlineData("sqlserver", "-- online-index: IX_A\nCREATE INDEX IX_A ON dbo.CONSENTS (a) WITH (ONLINE = ON);")]
    [InlineData("sqlserver", "-- online-index: IX_A\n-- guard: SELECT 1\nCREATE INDEX IX_B ON dbo.CONSENTS (a);")]
    [InlineData("postgresql", "-- online-index: ix_a\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON audit_log_entries (seq);")]
    public void OnlineIndexStep_WithWrongFormNameGuardOrMarker_IsRejected(string engine, string sql) => Rejected(engine, sql);

    [Theory]
    [InlineData("CREATE INDEX IX_A ON AUDIT_LOG_ENTRIES (tenant_id, seq);")]
    [InlineData("DROP INDEX idx_audit_target_table ON dbo.AUDIT_LOG_ENTRIES;")]
    [InlineData("-- online-index: ix_a\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_a ON audit_log_entries (seq);")]
    public void AuditIndex_WithoutPhase3Marker_IsRejected(string sql) => Rejected("postgresql", sql);

    [Theory]
    [InlineData("postgresql", "-- phase3: SEC-1785-W0-4\nCREATE INDEX ix_audit_tenant_seq ON AUDIT_LOG_ENTRIES (tenant_id, seq);")]
    [InlineData("postgresql", "-- phase3: SEC-1785-W0-4\nDROP INDEX IF EXISTS idx_audit_target_table;")]
    [InlineData("postgresql", "-- phase3: SEC-1785-W0-4\n-- online-index: ix_audit_occurred\nCREATE INDEX CONCURRENTLY IF NOT EXISTS ix_audit_occurred ON audit_log_entries (occurred_at);")]
    [InlineData("sqlserver", "-- phase3: SEC-1785-W0-4\nCREATE NONCLUSTERED INDEX IX_AUDIT_TENANT_SEQ ON dbo.AUDIT_LOG_ENTRIES (tenant_id, seq);\n-- batch\nDROP INDEX idx_audit_target_table ON dbo.AUDIT_LOG_ENTRIES;")]
    public void AuditIndex_WithPhase3Marker_IsAccepted(string engine, string sql) => Parse(engine, sql).Phase3Marker.ShouldBe("SEC-1785-W0-4");

    [Theory]
    [InlineData("-- phase3: SEC-1785-W0-4\nALTER TABLE AUDIT_LOG_ENTRIES ADD CONSTRAINT ck CHECK (seq > 0);")]
    [InlineData("-- phase3: SEC-1785-W0-4\nCREATE INDEX ix_a ON AUDIT_LOG_ENTRIES (seq);\nDELETE FROM AUDIT_LOG_ENTRIES;")]
    [InlineData("-- phase3: SEC-1785-W0-4\nALTER TABLE AUDIT_LOG_ENTRIES DROP COLUMN seq;")]
    public void OtherAuditTableStatements_StayForbidden_EvenWithMarker(string sql) => Rejected("postgresql", sql);

    private const string PgPurgeRoutine =
        "CREATE OR REPLACE FUNCTION autheris_audit_purge(max_seq BIGINT) RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $purge$\n" +
        "DECLARE deleted BIGINT;\nBEGIN\n    PERFORM set_config('autheris.audit_purge_authorized', 'true', true);\n" +
        "    DELETE FROM AUDIT_LOG_ENTRIES WHERE seq <= max_seq;\n    GET DIAGNOSTICS deleted = ROW_COUNT;\n    RETURN deleted;\nEND;\n$purge$;";

    [Fact]
    public void AuditRoutine_PostgreSql_WithPhase3Marker_IsAccepted() =>
        Parse("postgresql", "-- phase3: SEC-1785-W0-4\n" + PgPurgeRoutine).Phase3Marker.ShouldNotBeNull();

    [Fact]
    public void AuditRoutine_WithoutPhase3Marker_IsRejected() => Rejected("postgresql", PgPurgeRoutine);

    [Theory]
    [InlineData("EXECUTE 'DELETE FROM AUDIT_LOG_ENTRIES';")]
    [InlineData("COMMIT;")]
    [InlineData("TRUNCATE AUDIT_LOG_ENTRIES;")]
    [InlineData("GRANT DELETE ON AUDIT_LOG_ENTRIES TO public;")]
    public void AuditRoutineBody_WithDynamicSqlOrForbiddenStatement_IsRejected(string bodyStatement)
    {
        var sql = "-- phase3: SEC-1785-W0-4\nCREATE OR REPLACE FUNCTION autheris_audit_purge(max_seq BIGINT) RETURNS BIGINT LANGUAGE plpgsql AS $purge$\nBEGIN\n    " +
            bodyStatement + "\n    RETURN 0;\nEND;\n$purge$;";

        Rejected("postgresql", sql);
    }

    [Fact]
    public void NonAuditRoutine_IsNotExempt()
    {
        // Only routines named autheris_audit_* get the routine treatment; any other function body is linted as plain statements.
        Rejected("postgresql", "-- phase3: SEC-1785-W0-4\nCREATE OR REPLACE FUNCTION other_purge() RETURNS void LANGUAGE plpgsql AS $x$\nBEGIN\n    DELETE FROM AUDIT_LOG_ENTRIES;\nEND;\n$x$;");
    }

    private const string SqlServerPurgeRoutine =
        "CREATE OR ALTER PROCEDURE dbo.autheris_audit_purge @max_seq BIGINT\nWITH EXECUTE AS OWNER\nAS\nBEGIN\n    SET NOCOUNT ON;\n" +
        "    EXEC sp_set_session_context N'audit_purge_authorized', 1;\n    DELETE FROM dbo.AUDIT_LOG_ENTRIES WHERE seq <= @max_seq;\nEND;";

    [Fact]
    public void AuditRoutine_SqlServer_WithPhase3Marker_IsAccepted() =>
        Parse("sqlserver", "-- phase3: SEC-1785-W0-4\nCREATE TABLE dbo.X (a INT);\n-- batch\n" + SqlServerPurgeRoutine).Batches.Count.ShouldBe(2);

    [Theory]
    [InlineData("DECLARE @s NVARCHAR(MAX) = N'DELETE FROM dbo.AUDIT_LOG_ENTRIES';\n    EXEC (@s);")]
    [InlineData("EXEC sp_executesql N'DELETE FROM dbo.AUDIT_LOG_ENTRIES';")]
    [InlineData("EXECUTE AS USER = 'dbo';")]
    [InlineData("COMMIT;")]
    public void AuditRoutine_SqlServer_WithDynamicSqlInBody_IsRejected(string statement) =>
        Rejected("sqlserver", "-- phase3: SEC-1785-W0-4\n-- batch\n" + SqlServerPurgeRoutine.Replace("SET NOCOUNT ON;", "SET NOCOUNT ON;\n    " + statement, StringComparison.Ordinal));

    [Fact]
    public void AuditTrigger_SqlServer_AloneInItsBatch_WithPhase3Marker_IsAccepted()
    {
        const string trigger =
            "CREATE OR ALTER TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES\nINSTEAD OF UPDATE, DELETE\nAS\nBEGIN\n    SET NOCOUNT ON;\n" +
            "    IF CAST(SESSION_CONTEXT(N'audit_purge_authorized') AS bit) = 1\n    BEGIN\n        DELETE e FROM dbo.AUDIT_LOG_ENTRIES e INNER JOIN deleted d ON e.rowid = d.rowid;\n        RETURN;\n    END;\n" +
            "    THROW 50042, 'AUDIT_LOG_ENTRIES is append-only', 1;\nEND;";

        Parse("sqlserver", "-- phase3: SEC-1785-W0-4\nCREATE TABLE dbo.X (a INT);\n-- batch\n" + trigger).Batches.Count.ShouldBe(2);
        Rejected("sqlserver", "CREATE TABLE dbo.X (a INT);\n-- batch\n" + trigger);
        Rejected("sqlserver", "-- phase3: SEC-1785-W0-4\n-- batch\n" + trigger.Replace("ON dbo.AUDIT_LOG_ENTRIES", "ON dbo.CONSENTS", StringComparison.Ordinal));
    }
}
