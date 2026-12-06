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

        sql.ShouldContain("IF TG_OP = 'DELETE' AND current_setting('autheris.audit_purge_authorized', true) = 'true' THEN");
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
        sql.ShouldContain("IF CAST(SESSION_CONTEXT(N'audit_purge_authorized') AS bit) = 1");
        sql.ShouldContain("THROW 50042, 'AUDIT_LOG_ENTRIES is append-only', 1;");
        sql.ShouldContain("CREATE TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD");
        sql.ShouldContain("CONSTRAINT fk_audit_truncate_guard FOREIGN KEY (seq) REFERENCES dbo.AUDIT_LOG_ENTRIES (seq)");
    }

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

        // Data modification is limited to the seed INSERTs; the append-only audit trigger and function are the only batches that may mention it.
        var outsideAuditObjects = batches.Where(b => !b.StartsWith("CREATE TRIGGER", StringComparison.OrdinalIgnoreCase) && !b.StartsWith("CREATE FUNCTION", StringComparison.OrdinalIgnoreCase));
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
