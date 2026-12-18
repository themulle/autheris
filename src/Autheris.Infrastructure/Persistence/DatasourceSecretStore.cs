namespace Autheris.Infrastructure.Persistence;

using System.Data;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Security;
using Microsoft.Data.SqlClient;

/// <summary>
/// Governance-database store for encrypted datasource secrets. Synchronous ADO.NET with a short command timeout: the secret provider
/// contract is synchronous. Parameters only; rows are never deleted from here and only replaced by the compare-and-replace of
/// server-managed plugin secrets (#1935). Moved out of <c>GovernanceRepository</c> (#1856 decomposition).
/// </summary>
public sealed class DatasourceSecretStore(IGovernanceSqlDialect dialect) : IDatasourceSecretStore
{
    private const int CommandTimeoutSeconds = 5;
    private const string PgInsertSql = "INSERT INTO datasource_secrets (secret_ref, domain, kek_id, ciphertext, created_at) VALUES (@ref, @domain, @kek, @ct, @created) ON CONFLICT (secret_ref) DO NOTHING";
    private const string SqlServerInsertSql = "INSERT INTO dbo.DATASOURCE_SECRETS (secret_ref, domain, kek_id, ciphertext, created_at) SELECT @ref, @domain, @kek, @ct, @created WHERE NOT EXISTS (SELECT 1 FROM dbo.DATASOURCE_SECRETS WITH (UPDLOCK, HOLDLOCK) WHERE secret_ref = @ref)";
    private const string PgFindSql = "SELECT secret_ref, domain, kek_id, ciphertext, created_at FROM datasource_secrets WHERE secret_ref = @ref";
    private const string SqlServerFindSql = "SELECT secret_ref, domain, kek_id, ciphertext, created_at FROM dbo.DATASOURCE_SECRETS WHERE secret_ref = @ref";

    private const string PgReplaceSql = "UPDATE datasource_secrets SET kek_id = @kek, ciphertext = @ct, created_at = @created WHERE secret_ref = @ref AND ciphertext = @expected";
    private const string SqlServerReplaceSql = "UPDATE dbo.DATASOURCE_SECRETS SET kek_id = @kek, ciphertext = @ct, created_at = @created WHERE secret_ref = @ref AND ciphertext = @expected";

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
        if (!reader.Read())
        {
            return null;
        }

        var created = UtcTimestamp.Read(reader, 4);
        return new DatasourceSecretRecord(reader.GetString(0), reader.GetString(1), reader.GetString(2), (byte[])reader.GetValue(3), created);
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
        cmd.AddBound("@expected", expectedCiphertext, DbType.Binary);
        return cmd.ExecuteNonQuery() == 1;
    }
}
