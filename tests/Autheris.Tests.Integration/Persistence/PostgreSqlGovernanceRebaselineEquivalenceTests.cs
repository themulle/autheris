namespace Autheris.Tests.Integration;

using System;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Npgsql;
using Xunit;

/// <summary>Governance re-baseline equivalence on PostgreSQL: see <see cref="GovernanceRebaselineEquivalenceTestsBase"/>.</summary>
[Trait("Category", "Security")]
public sealed class PostgreSqlGovernanceRebaselineEquivalenceTests : GovernanceRebaselineEquivalenceTestsBase
{
    protected override string Engine => "postgresql";
    protected override string AuditTable => "audit_log_entries";
    protected override string DropAuditTriggerSql => "DROP TRIGGER trg_audit_append_only_row ON audit_log_entries";
    protected override string AlterAuditFunctionBodySql =>
        "CREATE OR REPLACE FUNCTION autheris_audit_append_only() RETURNS trigger AS $f$ BEGIN RETURN OLD; END; $f$ LANGUAGE plpgsql";
    protected override string DropCheckConstraintSql => "ALTER TABLE tables DROP CONSTRAINT ck_tables_object_kind";
    protected override string DropUniqueIndexSql => "DROP INDEX ux_tables_natural_ci";
    protected override string TruncateAuditSql => "TRUNCATE TABLE audit_log_entries";

    protected override async Task<TestDb?> NewDbAsync()
    {
        var db = await PostgreSqlTestDatabase.CreateAsync();
        return db.IsAvailable ? new TestDb(db.ConnectionString, db.DisposeAsync) : null;
    }

    protected override Task ApplyAsync(string connectionString) =>
        GovernanceSchemaTestSupport.RunPostgreSqlAsync(connectionString, GovernanceMigrationMode.Apply);

    protected override async Task ApplyBaseOnlyAsync(string connectionString)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        await GovernanceBaseSqlApplier.ApplyAsync(conn, Engine);
    }

    protected override async Task ExecAsync(string connectionString, string sql)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    protected override async Task<long> CountAsync(string connectionString, string sql)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    protected override async Task PurgeAuthorizedDeleteAsync(string connectionString)
    {
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        await using var tx = await conn.BeginTransactionAsync();
        await using (var set = conn.CreateCommand())
        {
            set.Transaction = tx;
            set.CommandText = "SELECT set_config('autheris.audit_purge_authorized', 'true', true)";
            await set.ExecuteNonQueryAsync();
        }

        await using (var delete = conn.CreateCommand())
        {
            delete.Transaction = tx;
            delete.CommandText = "DELETE FROM audit_log_entries";
            await delete.ExecuteNonQueryAsync();
        }

        await tx.CommitAsync();
    }
}
