namespace Autheris.Tests.Integration;

using System;
using System.Data.Common;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// Step 0003 on a base-only database (the shipped base applied directly, no runner): the backfill derives the state from the approver columns and
/// never writes them, so an unapproved Unmasked row stays without an approver (and therefore not effective).
/// </summary>
[Trait("Category", "Security")]
public abstract class AccessProfileDecisionsMigration0003TestsBase
{
    protected abstract string Engine { get; }

    protected abstract Task<(DbConnection Connection, Func<ValueTask> Dispose)?> OpenAsync();

    protected abstract string Table { get; }

    [RequiresContainerRuntimeFact]
    public async Task Migration0003_Backfill_DoesNotMakeUnapprovedUnmaskedEffective()
    {
        if (await OpenAsync() is not { } opened)
        {
            return;
        }

        await using var _ = new AsyncDisposer(opened.Dispose);
        var conn = opened.Connection;
        await GovernanceBaseSqlApplier.ApplyAsync(conn, Engine);
        await ExecAsync(conn, "INSERT INTO access_profiles (profile_id, tenant_id, name, created_by) VALUES ('p1', 't1', 'n', 'adm1')");
        await ExecAsync(conn, $"INSERT INTO {Table} (profile_id, tenant_id, subject, subject_type, subject_norm, created_by) VALUES ('p1', 't1', 'pending-grp', 'Group', 'PENDING-GRP', 'adm1')");
        await ExecAsync(conn, $"INSERT INTO {Table} (profile_id, tenant_id, subject, subject_type, subject_norm, created_by, approved_by) VALUES ('p1', 't1', 'approved-grp', 'Group', 'APPROVED-GRP', 'adm1', 'adm2')");

        foreach (var batch in SqlMigrationStep.LoadEmbedded(Engine).Single(s => s.Version == 3 && s.Name == "access_profile_assignment_decisions").Batches)
        {
            await ExecAsync(conn, batch);
        }

        (await CountAsync(conn, $"SELECT COUNT(*) FROM {Table} WHERE subject = 'pending-grp' AND status = 'PENDING' AND approved_by IS NULL AND approved_at IS NULL AND assignment_id IS NOT NULL")).ShouldBe(1);
        (await CountAsync(conn, $"SELECT COUNT(*) FROM {Table} WHERE subject = 'approved-grp' AND status = 'APPROVED' AND approved_by = 'adm2' AND assignment_id IS NOT NULL")).ShouldBe(1);
        (await CountAsync(conn, $"SELECT COUNT(DISTINCT assignment_id) FROM {Table}")).ShouldBe(2);
    }

    private static async Task ExecAsync(DbConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<long> CountAsync(DbConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private sealed class AsyncDisposer(Func<ValueTask> dispose) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => dispose();
    }
}

public sealed class PostgreSqlAccessProfileDecisionsMigration0003Tests : AccessProfileDecisionsMigration0003TestsBase
{
    protected override string Engine => "postgresql";

    protected override string Table => "access_profile_assignments";

    protected override async Task<(DbConnection Connection, Func<ValueTask> Dispose)?> OpenAsync()
    {
        var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return null;
        }

        var conn = new NpgsqlConnection(db.ConnectionString);
        await conn.OpenAsync();
        return (conn, async () =>
        {
            await conn.DisposeAsync();
            await db.DisposeAsync();
        });
    }
}

public sealed class SqlServerAccessProfileDecisionsMigration0003Tests : AccessProfileDecisionsMigration0003TestsBase
{
    protected override string Engine => "sqlserver";

    protected override string Table => "dbo.ACCESS_PROFILE_ASSIGNMENTS";

    protected override async Task<(DbConnection Connection, Func<ValueTask> Dispose)?> OpenAsync()
    {
        var db = await SqlServerTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return null;
        }

        var conn = new SqlConnection(db.ConnectionString);
        await conn.OpenAsync();
        return (conn, async () =>
        {
            await conn.DisposeAsync();
            await db.DisposeAsync();
        });
    }
}
