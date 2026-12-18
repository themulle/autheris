namespace Autheris.Infrastructure.Persistence;

using System.Data;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Security;
using Microsoft.Data.SqlClient;

/// <summary>
/// Governance-database store for encrypted datasource secrets. Synchronous ADO.NET with a short command timeout: the secret provider
/// contract is synchronous. Parameters only. Rows are never deleted from here; they are replaced only by compare-and-replace (#1935, #1936),
/// which also carries the retained previous version, and the maintenance pass purges expired previous versions.
/// </summary>
public sealed class DatasourceSecretStore(IGovernanceSqlDialect dialect) : IDatasourceSecretStore
{
    private const int CommandTimeoutSeconds = 5;
    private const string Columns = "secret_ref, domain, kek_id, ciphertext, created_at, previous_ciphertext, previous_kek_id, previous_expires_at";
    private const string PgInsertSql = "INSERT INTO datasource_secrets (secret_ref, domain, kek_id, ciphertext, created_at) VALUES (@ref, @domain, @kek, @ct, @created) ON CONFLICT (secret_ref) DO NOTHING";
    private const string SqlServerInsertSql = "INSERT INTO dbo.DATASOURCE_SECRETS (secret_ref, domain, kek_id, ciphertext, created_at) SELECT @ref, @domain, @kek, @ct, @created WHERE NOT EXISTS (SELECT 1 FROM dbo.DATASOURCE_SECRETS WITH (UPDLOCK, HOLDLOCK) WHERE secret_ref = @ref)";
    private const string PgFindSql = "SELECT " + Columns + " FROM datasource_secrets WHERE secret_ref = @ref";
    private const string SqlServerFindSql = "SELECT " + Columns + " FROM dbo.DATASOURCE_SECRETS WHERE secret_ref = @ref";

    private const string ReplaceSet = "SET kek_id = @kek, ciphertext = @ct, created_at = @created, previous_ciphertext = @pct, previous_kek_id = @pkek, previous_expires_at = @pexp WHERE secret_ref = @ref AND ciphertext = @expected";
    private const string PgReplaceSql = "UPDATE datasource_secrets " + ReplaceSet;
    private const string SqlServerReplaceSql = "UPDATE dbo.DATASOURCE_SECRETS " + ReplaceSet;

    private const string NotUnderKeyWhere = "WHERE secret_ref > @after AND (kek_id <> @kek OR (previous_kek_id IS NOT NULL AND previous_kek_id <> @kek)) ORDER BY secret_ref";
    private const string PgNotUnderKeySql = "SELECT " + Columns + " FROM datasource_secrets " + NotUnderKeyWhere + " LIMIT @limit";
    private const string SqlServerNotUnderKeySql = "SELECT TOP (@limit) " + Columns + " FROM dbo.DATASOURCE_SECRETS " + NotUnderKeyWhere;

    private const string PurgeSet = "SET previous_ciphertext = NULL, previous_kek_id = NULL, previous_expires_at = NULL WHERE previous_expires_at IS NOT NULL AND previous_expires_at <= @now";
    private const string PgPurgeSql = "UPDATE datasource_secrets " + PurgeSet;
    private const string SqlServerPurgeSql = "UPDATE dbo.DATASOURCE_SECRETS " + PurgeSet;

    private readonly IGovernanceSqlDialect _dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    private readonly bool _isPg = dialect is PostgreSqlGovernanceDialect;

    public DatasourceSecretRecord? Find(string normalizedRef)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedRef);
        using var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        using var cmd = conn.CreateGovernanceCommand(null, _isPg ? PgFindSql : SqlServerFindSql);
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBound("@ref", normalizedRef);
        using var reader = cmd.ExecuteReader();
        return reader.Read() ? ReadRecord(reader) : null;
    }

    public bool TryInsert(DatasourceSecretRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        using var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        using var cmd = conn.CreateGovernanceCommand(null, _isPg ? PgInsertSql : SqlServerInsertSql);
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBound("@ref", record.SecretRef);
        cmd.AddBound("@domain", record.Domain);
        cmd.AddBound("@kek", record.KekId);
        cmd.AddBound("@ct", record.Ciphertext, DbType.Binary);
        cmd.AddBoundTimestamp("@created", record.CreatedAt);
        try
        {
            return cmd.ExecuteNonQuery() == 1;
        }
        catch (SqlException ex) when (ex.Number is 2601 or 2627)
        {
            return false;
        }
    }

    public bool TryReplace(DatasourceSecretRecord record, byte[] expectedCiphertext)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(expectedCiphertext);
        using var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        using var cmd = conn.CreateGovernanceCommand(null, _isPg ? PgReplaceSql : SqlServerReplaceSql);
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBound("@ref", record.SecretRef);
        cmd.AddBound("@kek", record.KekId);
        cmd.AddBound("@ct", record.Ciphertext, DbType.Binary);
        cmd.AddBoundTimestamp("@created", record.CreatedAt);
        cmd.AddBound("@pct", record.PreviousCiphertext, DbType.Binary);
        cmd.AddBound("@pkek", record.PreviousKekId, DbType.String);
        cmd.AddBoundTimestamp("@pexp", record.PreviousExpiresAt);
        cmd.AddBound("@expected", expectedCiphertext, DbType.Binary);
        return cmd.ExecuteNonQuery() == 1;
    }

    public IReadOnlyList<DatasourceSecretRecord> ListNotUnderKey(string primaryKekId, string afterRef, int limit)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(primaryKekId);
        ArgumentNullException.ThrowIfNull(afterRef);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        using var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        using var cmd = conn.CreateGovernanceCommand(null, _isPg ? PgNotUnderKeySql : SqlServerNotUnderKeySql);
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBound("@kek", primaryKekId);
        cmd.AddBound("@after", afterRef);
        cmd.AddBound("@limit", limit, DbType.Int32);
        using var reader = cmd.ExecuteReader();
        var rows = new List<DatasourceSecretRecord>();
        while (reader.Read())
        {
            rows.Add(ReadRecord(reader));
        }

        return rows;
    }

    public int PurgeExpiredPrevious(DateTimeOffset now)
    {
        using var conn = _dialect.CreateConnection();
        conn.OpenGovernance();
        using var cmd = conn.CreateGovernanceCommand(null, _isPg ? PgPurgeSql : SqlServerPurgeSql);
        cmd.CommandTimeout = CommandTimeoutSeconds;
        cmd.AddBoundTimestamp("@now", now);
        return cmd.ExecuteNonQuery();
    }

    private static DatasourceSecretRecord ReadRecord(System.Data.Common.DbDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        reader.GetString(2),
        (byte[])reader.GetValue(3),
        UtcTimestamp.Read(reader, 4),
        reader.IsDBNull(5) ? null : (byte[])reader.GetValue(5),
        reader.IsDBNull(6) ? null : reader.GetString(6),
        UtcTimestamp.ReadNullable(reader, 7));
}
