using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Reads the committed table policy epochs (<c>POLICY_EPOCHS</c>) and tenant governance epochs (<c>GOVERNANCE_EPOCHS</c>) for the
/// database reconciliation of cached decisions, and bumps a tenant governance epoch inside a caller's write transaction. The
/// statements are the same on PostgreSQL and SQL Server except for the tenant epoch upsert.
/// </summary>
public sealed class PolicyEpochStore(IGovernanceSqlDialect dialect) : IPolicyEpochChangeReader
{
    internal const string TableEpochsSinceSql = "SELECT table_id, domain, schema_name, table_name, epoch FROM POLICY_EPOCHS WHERE updated_at >= @since";
    internal const string TenantEpochsSinceSql = "SELECT tenant_id, epoch FROM GOVERNANCE_EPOCHS WHERE updated_at >= @since";

    internal const string BumpTenantEpochPgSql =
        "INSERT INTO GOVERNANCE_EPOCHS (tenant_id, epoch, updated_at) VALUES (@tenantId, 1, @updatedAt) " +
        "ON CONFLICT (tenant_id) DO UPDATE SET epoch = GOVERNANCE_EPOCHS.epoch + 1, updated_at = EXCLUDED.updated_at";

    internal const string BumpTenantEpochSsSql =
        "MERGE GOVERNANCE_EPOCHS WITH (HOLDLOCK) AS target USING (VALUES (@tenantId)) AS source (tenant_id) " +
        "ON target.tenant_id = source.tenant_id WHEN MATCHED THEN UPDATE SET epoch = target.epoch + 1, updated_at = @updatedAt " +
        "WHEN NOT MATCHED THEN INSERT (tenant_id, epoch, updated_at) VALUES (@tenantId, 1, @updatedAt);";

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));

    public async Task<PolicyEpochChanges> GetChangesSinceAsync(DateTimeOffset since, CancellationToken ct = default)
    {
        await using var conn = _dialect.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var tables = new List<PolicyEpochStamp>();
        await using (var cmd = Command(conn, TableEpochsSinceSql, since))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                tables.Add(new PolicyEpochStamp(
                    Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture) ?? string.Empty,
                    new TableIdentifier(reader.GetString(1), reader.GetString(2), reader.GetString(3)),
                    Convert.ToInt64(reader.GetValue(4), CultureInfo.InvariantCulture)));
            }
        }

        var tenants = new List<TenantEpochStamp>();
        await using (var cmd = Command(conn, TenantEpochsSinceSql, since))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                tenants.Add(new TenantEpochStamp(reader.GetString(0), Convert.ToInt64(reader.GetValue(1), CultureInfo.InvariantCulture)));
            }
        }

        return new PolicyEpochChanges(tables, tenants);
    }

    /// <summary>
    /// Bumps the governance epoch of <paramref name="tenantId"/> inside <paramref name="tx"/>, so other replicas observe the change from the
    /// database even when the post-commit cache invalidation of the writer never runs.
    /// </summary>
    internal static async Task BumpTenantEpochInTxAsync(DbConnection conn, DbTransaction tx, bool sqlServer, string tenantId, DateTimeOffset now, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sqlServer ? BumpTenantEpochSsSql : BumpTenantEpochPgSql;
        cmd.AddBound("@tenantId", tenantId);
        cmd.AddBound("@updatedAt", UtcTimestamp.ToDb(now), DbType.DateTimeOffset);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Awaits <paramref name="first"/> (a table epoch bump in <paramref name="tx"/>), then bumps the tenant governance epoch in it.</summary>
    internal static async Task BumpTenantEpochAfterAsync(Task first, DbTransaction tx, bool sqlServer, string tenantId, CancellationToken ct)
    {
        await first.ConfigureAwait(false);
        var conn = tx.Connection ?? throw new InvalidOperationException("Transaction connection unavailable.");
        await BumpTenantEpochInTxAsync(conn, tx, sqlServer, tenantId, UtcTimestamp.Now(), ct).ConfigureAwait(false);
    }

    private static DbCommand Command(DbConnection conn, string sql, DateTimeOffset since)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.AddBound("@since", UtcTimestamp.ToDb(since), DbType.DateTimeOffset);
        return cmd;
    }
}
