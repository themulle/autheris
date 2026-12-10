namespace Autheris.Tests.Integration;

using System;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Data.SqlClient;
using Xunit;

/// <summary>Governance re-baseline equivalence on SQL Server: see <see cref="GovernanceRebaselineEquivalenceTestsBase"/>.</summary>
[Trait("Category", "Security")]
public sealed class SqlServerGovernanceRebaselineEquivalenceTests : GovernanceRebaselineEquivalenceTestsBase
{
    protected override string Engine => "sqlserver";
    protected override string AuditTable => "dbo.AUDIT_LOG_ENTRIES";
    protected override string DropAuditTriggerSql => "DROP TRIGGER dbo.trg_audit_append_only";
    protected override string AlterAuditFunctionBodySql =>
        "ALTER TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES INSTEAD OF UPDATE, DELETE AS BEGIN SET NOCOUNT ON; RETURN; END";
    protected override string DropCheckConstraintSql => "ALTER TABLE dbo.TABLES DROP CONSTRAINT CK_TABLES_object_kind";
    protected override string DropUniqueIndexSql => "DROP INDEX ux_tables_natural_ci ON dbo.TABLES";
    protected override string TruncateAuditSql => "TRUNCATE TABLE dbo.AUDIT_LOG_ENTRIES";

    protected override async Task<TestDb?> NewDbAsync()
    {
        var db = await SqlServerTestDatabase.CreateAsync();
        return db.IsAvailable ? new TestDb(db.ConnectionString, db.DisposeAsync) : null;
    }

    protected override Task ApplyAsync(string connectionString) =>
        GovernanceSchemaTestSupport.RunSqlServerAsync(connectionString, GovernanceMigrationMode.Apply);

    protected override async Task ApplyBaseOnlyAsync(string connectionString)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await GovernanceBaseSqlApplier.ApplyAsync(conn, Engine);
    }

    protected override async Task ExecAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    protected override async Task<long> CountAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    protected override async Task PurgeAuthorizedDeleteAsync(string connectionString)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "EXEC sp_set_session_context @key = N'audit_purge_authorized', @value = 1; DELETE FROM dbo.AUDIT_LOG_ENTRIES;";
        await cmd.ExecuteNonQueryAsync();
    }
}
