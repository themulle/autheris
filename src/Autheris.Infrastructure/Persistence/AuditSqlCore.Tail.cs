namespace Autheris.Infrastructure.Persistence;

using System;
using System.Data.Common;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

/// <summary>The chain tail reads: synchronous for the startup anchor check, asynchronous for every path that holds the chain lock.</summary>
internal static partial class AuditSqlCore
{
    public static (string? Hash, long Sequence) ReadAuditTail(
        DbConnection conn,
        DbTransaction? tx,
        string tailSql,
        string countSql)
    {
        string? hash = null;
        long? seq = null;

        using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = tailSql;
            using var reader = cmd.ExecuteReader();
            if (reader.Read())
            {
                hash = reader.GetString(0);
                seq = reader.IsDBNull(1) ? null : reader.GetInt64(1);
            }
        }

        if (hash == null) return (null, 0);
        if (seq.HasValue) return (hash, seq.Value);

        using var countCmd = conn.CreateCommand();
        countCmd.Transaction = tx;
        countCmd.CommandText = countSql;
        var count = Convert.ToInt64(countCmd.ExecuteScalar());
        return (hash, count);
    }

    /// <summary>
    /// The asynchronous tail read of the append path, which runs while the audit chain lock is held: no thread-pool thread blocks on I/O
    /// under the lock. Same result as <see cref="ReadAuditTail"/>.
    /// </summary>
    public static async Task<(string? Hash, long Sequence)> ReadAuditTailAsync(
        DbConnection conn,
        DbTransaction? tx,
        string tailSql,
        string countSql,
        CancellationToken ct)
    {
        string? hash = null;
        long? seq = null;

        await using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = tailSql;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                hash = reader.GetString(0);
                seq = await reader.IsDBNullAsync(1, ct).ConfigureAwait(false) ? null : reader.GetInt64(1);
            }
        }

        if (hash == null) return (null, 0);
        if (seq.HasValue) return (hash, seq.Value);

        await using var countCmd = conn.CreateCommand();
        countCmd.Transaction = tx;
        countCmd.CommandText = countSql;
        var count = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        return (hash, count);
    }
}
