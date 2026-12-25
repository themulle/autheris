namespace Autheris.Tests.Integration;

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Shouldly;
using Xunit;

public abstract partial class GovernanceUpgradeTestsBase
{
    private const string ClearOriginStep = "consent_column_rule_origin";
    private const string OverrideAt = "'2026-06-01T00:00:00+00:00'";

    /// <summary>
    /// Issue #2042: existing clear rules become a release only where the stored data proves it, everything else keeps no origin (treated as a
    /// snapshot). A replica of the previous version still inserts without the column, and the runbook query runs on the schema before the step.
    /// </summary>
    [Fact]
    public Task ClearOriginStep_MarksOnlyProvenReleases_AndTheRunbookQueryRunsBeforeIt() => WithDbAsync(async db =>
    {
        var cs = db.ConnectionString;
        var version = SqlMigrationStep.LoadEmbedded(Engine).Single(s => s.Name == ClearOriginStep).Version;
        await RunAsync(cs, GovernanceMigrationMode.Apply, stepCap: version - 1);

        await ExecAsync(cs, "INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('t2042', 'Database', 'src', 'sch', 'tbl', 'tbl', 1)");
        foreach (var column in new[] { "salary", "region" })
        {
            await ExecAsync(cs, $"INSERT INTO TABLE_COLUMNS (id, table_id, column_name, data_type) VALUES ('c-{column}', 't2042', '{column}', 'text')");
        }

        await ExecAsync(cs, "INSERT INTO COLUMN_MASK_OVERRIDES (id, scope, table_column_id, code, mask_function, updated_by, updated_at) " +
            $"VALUES ('20420000-0000-0000-0000-000000000001', 'local', 'c-salary', NULL, 'NULLIFY', 'steward', {OverrideAt})");

        async Task GrantAsync(string id, string source, string from, string column = "salary", int level = 2, int renewals = 0, string? grantee = null)
        {
            await ExecAsync(cs, "INSERT INTO CONSENTS (id, table_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, grant_source, renewal_count) " +
                $"VALUES ('{id}', 't2042', 'ALLOW', 'USER', '{grantee ?? "u-" + id}', '{from}T00:00:00+00:00', '2099-01-01T00:00:00+00:00', 0, '{source}', {renewals})");
            await ExecAsync(cs, "INSERT INTO CONSENT_COLUMN_RULES (id, consent_id, table_column_id, column_name, access_level) " +
                $"VALUES ('r-{id}', '{id}', 'c-{column}', '{column}', {level})");
        }

        await GrantAsync("proven", "DECLARATIVE", "2026-07-01");
        await GrantAsync("before", "DECLARATIVE", "2026-05-01");
        await GrantAsync("renewed", "DECLARATIVE", "2026-07-01", renewals: 1);
        await GrantAsync("request", "CONSENT_REQUEST", "2026-07-01");
        await GrantAsync("unprotected", "DECLARATIVE", "2026-07-01", column: "region");
        await GrantAsync("masked", "DECLARATIVE", "2026-07-01", level: 1);
        await GrantAsync("replaced", "DECLARATIVE", "2026-07-01", grantee: "u-before");
        await ExecAsync(cs, "INSERT INTO CONSENTS (id, table_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, grant_kind, target_columns) " +
            "VALUES ('unmask', 't2042', 'ALLOW', 'USER', 'u-request', '2026-07-01T00:00:00+00:00', '2099-01-01T00:00:00+00:00', 0, 'UNMASK', '[\"Salary\"]')");

        var query = RunbookQuery("4.ak4");
        (await CountAsync(cs, $"SELECT COUNT(*) FROM ({query}) q")).ShouldBe(5);
        (await QueryAsync(cs, $"SELECT q.id FROM ({query}) q WHERE q.covered_by_unmask_grant = 1")).ShouldBe("request");

        await RunAsync(cs, GovernanceMigrationMode.Apply);

        (await QueryAsync(cs, "SELECT consent_id FROM CONSENT_COLUMN_RULES WHERE clear_origin = 'RELEASE'")).ShouldBe("proven");
        (await CountAsync(cs, "SELECT COUNT(*) FROM CONSENT_COLUMN_RULES WHERE clear_origin IS NOT NULL")).ShouldBe(1);

        // The insert of the previous version names no origin; a value outside the vocabulary is refused.
        await GrantAsync("old-replica", "DECLARATIVE", "2026-08-01");
        (await CountAsync(cs, "SELECT COUNT(*) FROM CONSENT_COLUMN_RULES WHERE consent_id = 'old-replica' AND clear_origin IS NULL")).ShouldBe(1);
        await Should.ThrowAsync<System.Data.Common.DbException>(() => ExecAsync(cs, "UPDATE CONSENT_COLUMN_RULES SET clear_origin = 'STATED' WHERE consent_id = 'old-replica'"));

        await RunAsync(cs, GovernanceMigrationMode.Verify);
    });

    /// <summary>A query of a runbook section without its ORDER BY (SQL Server refuses one in a derived table).</summary>
    private static string RunbookQuery(string sectionNumber, int index = 0)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        var runbook = File.ReadAllText(Path.Combine(dir.ShouldNotBeNull().FullName, "docs", "operations-runbook.md"));
        var section = runbook[runbook.IndexOf($"### {sectionNumber} ", StringComparison.Ordinal)..];
        var start = 0;
        for (var i = 0; i <= index; i++)
        {
            start = section.IndexOf("```sql", start, StringComparison.Ordinal) + "```sql".Length;
        }

        return section[start..section.IndexOf("ORDER BY", start, StringComparison.Ordinal)];
    }
}
