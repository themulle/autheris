using System.Text.RegularExpressions;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed partial class GovernanceBaseSecurityTests
{
    [GeneratedRegex(@"\b(GRANT|DENY|REVOKE|DROP|xp_cmdshell|sp_configure|OPENROWSET)\b|\b(CREATE|ALTER)\s+(ROLE|USER|LOGIN)\b|CREATE\s+EXTENSION", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Forbidden();

    [GeneratedRegex(@"\bON\s+(DELETE|UPDATE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReferentialAction();

    [GeneratedRegex(@"\b(DELETE|UPDATE|TRUNCATE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DataModification();

    [GeneratedRegex(@"IF\s+NOT\s+EXISTS|IF\s+EXISTS|IF\s+OBJECT_ID|OR\s+REPLACE|CREATE\s+OR\s+ALTER|ON\s+CONFLICT", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IdempotencyGuard();

    [GeneratedRegex(@"N?'(?:[^']|'')*'", RegexOptions.CultureInvariant)]
    private static partial Regex StringLiteral();

    [Fact]
    public void BaseSql_PostgreSql_AuditFunctionKeepsPurgeAuthorizationAndErrcode()
    {
        var sql = GovernanceBaseStep.ReadSql("postgresql");

        sql.ShouldContain("IF TG_OP = 'DELETE'\n       AND current_setting('autheris.audit_purge_authorized', true) = 'true'");
        sql.ShouldContain("AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID)");
        sql.ShouldContain("AND OLD.seq < COALESCE((SELECT MAX(p.first_surviving_seq) FROM AUDIT_PURGE_CHECKPOINTS p), 0) THEN");
        sql.ShouldContain("RETURN OLD;");
        sql.ShouldContain("RAISE EXCEPTION 'AUDIT_LOG_ENTRIES is append-only (%)', TG_OP USING ERRCODE = '42501';");
        sql.ShouldContain("CREATE TRIGGER trg_audit_append_only_row BEFORE UPDATE OR DELETE ON AUDIT_LOG_ENTRIES\nFOR EACH ROW EXECUTE FUNCTION autheris_audit_append_only();");
        sql.ShouldContain("CREATE TRIGGER trg_audit_append_only_trunc BEFORE TRUNCATE ON AUDIT_LOG_ENTRIES\nFOR EACH STATEMENT EXECUTE FUNCTION autheris_audit_append_only();");
    }

    [Fact]
    public void BaseSql_SqlServer_TriggerKeepsSessionContextGuardAndTruncateGuardFk()
    {
        var sql = GovernanceBaseStep.ReadSql("sqlserver");

        sql.ShouldContain("INSTEAD OF UPDATE, DELETE");
        sql.ShouldContain("IF (SELECT COUNT(*) FROM inserted) = 0\n       AND CAST(SESSION_CONTEXT(N'audit_purge_authorized') AS bit) = 1\n       AND USER_NAME() = N'dbo'");
        sql.ShouldContain("WHERE d.seq >= ISNULL((SELECT MAX(p.first_surviving_seq) FROM dbo.AUDIT_PURGE_CHECKPOINTS p), 0)) = 0");
        sql.ShouldContain("INNER JOIN deleted d ON e.rowid = d.rowid;");
        sql.ShouldNotContain("ON e.id = d.id");
        sql.ShouldContain("THROW 50042, 'AUDIT_LOG_ENTRIES is append-only', 1;");
        sql.ShouldContain("CREATE TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD");
        sql.ShouldContain("CONSTRAINT fk_audit_truncate_guard FOREIGN KEY (seq) REFERENCES dbo.AUDIT_LOG_ENTRIES (seq)");
    }

    [Fact]
    public void BaseSql_PostgreSql_PurgeRoutineIsDefinerRightsAndCheckpointBound()
    {
        var batch = Batch("postgresql", "CREATE FUNCTION autheris_audit_purge_batch(");

        batch.ShouldContain("$purge$ LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT;");
        batch.ShouldContain("to_regclass('pg_temp.audit_log_entries') IS NOT NULL OR to_regclass('pg_temp.audit_purge_checkpoints') IS NOT NULL");
        batch.ShouldContain("RAISE EXCEPTION 'audit purge refused: no purge checkpoint' USING ERRCODE = '42501';");
        batch.ShouldContain("PERFORM 1 FROM AUDIT_LOG_ENTRIES e WHERE e.seq = v_first_surviving AND e.prev_hash = v_surviving_prev_hash;");
        batch.ShouldContain("v_upper := LEAST(p_max_seq, v_first_surviving - 1);");
        batch.ShouldContain("PERFORM set_config('autheris.audit_purge_authorized', '', true);");
    }

    [Fact]
    public void BaseSql_SqlServer_PurgeProcedureIsOwnerContextAndCheckpointBound()
    {
        var batch = Batch("sqlserver", "CREATE PROCEDURE dbo.autheris_audit_purge_batch");

        batch.ShouldContain("WITH EXECUTE AS OWNER");
        batch.ShouldContain("THROW 50043, 'audit purge refused: no purge checkpoint', 1;");
        batch.ShouldContain("WHERE e.seq = @firstSurviving AND e.prev_hash = @survivingPrevHash) = 0");
        batch.ShouldContain("SET @upper = CASE WHEN @maxSeq < @firstSurviving - 1 THEN @maxSeq ELSE @firstSurviving - 1 END;");
        batch.ShouldContain("EXEC sp_set_session_context @key = N'audit_purge_authorized', @value = NULL;");
    }

    [Theory]
    [InlineData("postgresql", "CREATE TRIGGER trg_grant_records_append_only BEFORE UPDATE OR DELETE ON GRANT_RECORDS")]
    [InlineData("postgresql", "CREATE TRIGGER trg_audit_purge_checkpoints_append_only BEFORE UPDATE OR DELETE ON AUDIT_PURGE_CHECKPOINTS")]
    [InlineData("postgresql", "CREATE TRIGGER trg_consent_events_no_update BEFORE UPDATE ON CONSENT_EVENTS")]
    [InlineData("sqlserver", "CREATE TRIGGER dbo.trg_grant_records_append_only ON dbo.GRANT_RECORDS\nAFTER UPDATE, DELETE")]
    [InlineData("sqlserver", "CREATE TRIGGER dbo.trg_audit_purge_checkpoints_append_only ON dbo.AUDIT_PURGE_CHECKPOINTS\nAFTER UPDATE, DELETE")]
    [InlineData("sqlserver", "CREATE TRIGGER dbo.trg_consent_events_no_update ON dbo.CONSENT_EVENTS\nAFTER UPDATE")]
    public void BaseSql_LedgerTablesHaveAppendOnlyTriggers(string engine, string trigger)
    {
        var batch = Batch(engine, trigger);

        batch.ShouldContain(engine == "postgresql" ? "EXECUTE FUNCTION autheris_ledger_append_only();" : "THROW 50045");
        if (engine == "postgresql")
        {
            Batch(engine, "CREATE FUNCTION autheris_ledger_append_only()").ShouldContain("RAISE EXCEPTION '% is append-only (%)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';");
        }
    }

    private static string Batch(string engine, string start) =>
        GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql(engine))
            .Select(BaseSqlParser.StripComments)
            .Select(b => b.Trim())
            .Single(b => b.StartsWith(start, StringComparison.Ordinal));

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_HasNoGuardedOrPrivilegeStatements(string engine)
    {
        // String literals are values (for example the 'DENY' default of CONSENT_ROW_SCOPES.uncovered), not statements.
        var batches = GovernanceBaseStep.Batches(GovernanceBaseStep.ReadSql(engine))
            .Select(BaseSqlParser.StripComments)
            .Select(b => StringLiteral().Replace(b, "''").Trim())
            .ToArray();

        batches.Where(b => Forbidden().IsMatch(b)).ShouldBeEmpty();

        // Data modification is limited to the seed INSERTs; the append-only triggers, their functions and the audit purge routine are the only
        // batches that may mention it.
        var outsideAuditObjects = batches.Where(b => !b.StartsWith("CREATE TRIGGER", StringComparison.OrdinalIgnoreCase)
            && !b.StartsWith("CREATE FUNCTION", StringComparison.OrdinalIgnoreCase)
            && !b.StartsWith("CREATE PROCEDURE dbo.autheris_audit_", StringComparison.OrdinalIgnoreCase));
        outsideAuditObjects.Where(b => DataModification().IsMatch(ReferentialAction().Replace(b, " "))).ShouldBeEmpty();
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_HasNoIdempotencyGuards(string engine)
    {
        IdempotencyGuard().IsMatch(BaseSqlParser.StripComments(GovernanceBaseStep.ReadSql(engine))).ShouldBeFalse();
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseSql_ConsentRequestsTenantId_NotNullNoDefault(string engine)
    {
        var table = BaseSqlParser.ParseTables(GovernanceBaseStep.ReadSql(engine)).Single(t => t.Name.Equals("CONSENT_REQUESTS", StringComparison.OrdinalIgnoreCase));
        table.Columns.Single(c => c.Name == "tenant_id").Nullable.ShouldBeFalse();

        var sql = BaseSqlParser.StripComments(GovernanceBaseStep.ReadSql(engine));
        sql.ShouldNotContain("legacy-single-tenant");
    }

    [Theory]
    [InlineData("postgresql")]
    [InlineData("sqlserver")]
    public void BaseStep_IsTransactional(string engine)
    {
        GovernanceBaseStep.Load(engine).Transactional.ShouldBeTrue();
    }
}
