namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

/// <summary>Brings stored audit dead letters back into the hash chain.</summary>
internal static partial class AuditSqlCore
{
    // The errors SQL Server reports for a row it refuses: NULL (515), constraint (547), duplicate key (2601, 2627), text too long (2628, 8152).
    // SqlException carries no SQLSTATE.
    private static readonly HashSet<string> SqlServerRowErrors = ["515", "547", "2601", "2627", "2628", "8152"];

    /// <summary>
    /// Appends up to <paramref name="maxBatches"/> stored dead letters to the chain, oldest first, and returns their number; fewer means that none
    /// is left but refused ones. Each batch is claimed by deleting its row in the transaction that appends it, so two replicas never append the
    /// same batch. A batch the store refuses for its content is split, so only the refused entries stay stored; any other failure ends the run.
    /// </summary>
    public static async Task<int> ReplayDeadLettersAsync(
        DbConnection conn,
        IGovernanceSqlDialect dialect,
        int maxBatches,
        Func<DbTransaction, IReadOnlyList<AuditLogEntry>, CancellationToken, Task> appendAndCommitAsync,
        ILogger? logger,
        CancellationToken ct)
    {
        var sqlServer = dialect is SqlServerGovernanceDialect;
        var ids = new List<string>();
        await using (var selectCmd = conn.CreateCommand())
        {
            selectCmd.CommandText = sqlServer
                ? "SELECT id FROM dbo.AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC"
                : "SELECT id FROM AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC";
            await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                ids.Add(reader.GetString(0));
            }
        }

        int replayed = 0;
        for (var next = 0; next < ids.Count && replayed < maxBatches; next++)
        {
            var id = ids[next];
            IReadOnlyList<AuditLogEntry> batch = [];

            await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
            try
            {
                if (await ClaimDeadLetterAsync(conn, tx, sqlServer, id, ct).ConfigureAwait(false) is not { } batchJson)
                {
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    continue;
                }

                batch = AuditDeadLetterSerializer.DeserializeBatch(batchJson);
                await appendAndCommitAsync(tx, AuditDeadLetterSerializer.PrepareReplayBatch(batch), ct).ConfigureAwait(false);
                replayed++;
            }
            catch (Exception ex) when (ex is System.Text.Json.JsonException || (ex is DbException db && IsRefusedForItsContent(db)))
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                if (batch.Count > 1)
                {
                    ids.InsertRange(next + 1, await SplitDeadLetterAsync(conn, sqlServer, id, batch, AuditDeadLetterSerializer.FormatSafeReason(ex), ct).ConfigureAwait(false));
                    continue;
                }

                logger?.LogError("Audit dead letter {Id} cannot be appended to the chain ({Reason}); it stays stored.", id, AuditDeadLetterSerializer.FormatSafeReason(ex));
            }
        }

        return replayed;
    }

    /// <summary>Deletes a stored batch in the transaction and returns it; null when another replica took it.</summary>
    private static async Task<string?> ClaimDeadLetterAsync(DbConnection conn, DbTransaction tx, bool sqlServer, string id, CancellationToken ct)
    {
        await using var claim = conn.CreateCommand();
        claim.Transaction = tx;
        claim.CommandText = sqlServer
            ? "DELETE FROM dbo.AUDIT_DEAD_LETTER OUTPUT DELETED.batch_json WHERE id = @id"
            : "DELETE FROM AUDIT_DEAD_LETTER WHERE id = @id RETURNING batch_json";
        claim.AddBound("@id", id, System.Data.DbType.String);
        return await claim.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    /// <summary>Replaces a refused batch by one dead letter per entry, in one transaction, and returns their ids in the order of the batch.</summary>
    private static async Task<List<string>> SplitDeadLetterAsync(
        DbConnection conn, bool sqlServer, string id, IReadOnlyList<AuditLogEntry> batch, string reason, CancellationToken ct)
    {
        var ids = new List<string>(batch.Count);
        await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
        if (await ClaimDeadLetterAsync(conn, tx, sqlServer, id, ct).ConfigureAwait(false) is null)
        {
            return ids;
        }

        foreach (var entry in batch)
        {
            ids.Add(Guid.NewGuid().ToString("N"));
            await using var insert = CreateDeadLetterInsert(conn, sqlServer, ids[^1], [entry], reason);
            insert.Transaction = tx;
            await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return ids;
    }

    private static DbCommand CreateDeadLetterInsert(DbConnection conn, bool sqlServer, string id, IReadOnlyList<AuditLogEntry> batch, string reason)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = sqlServer
            ? "INSERT INTO dbo.AUDIT_DEAD_LETTER (id, batch_json, error_message, failed_at) VALUES (@id, @batch, @err, @failed)"
            : "INSERT INTO AUDIT_DEAD_LETTER (id, batch_json, error_message, failed_at) VALUES (@id, @batch, @err, @failed)";
        cmd.AddBound("@id", id, System.Data.DbType.String);
        cmd.AddBound("@batch", AuditDeadLetterSerializer.SerializeBatch(batch), System.Data.DbType.String);
        cmd.AddBound("@err", reason, System.Data.DbType.String);
        cmd.AddBound("@failed", UtcTimestamp.Now(), System.Data.DbType.DateTimeOffset);
        return cmd;
    }

    /// <summary>The store works and rejects the row itself: a value (SQLSTATE class 22) or a constraint (class 23), or the same as a number.</summary>
    private static bool IsRefusedForItsContent(DbException ex) =>
        ex.SqlState is { Length: 5 } state && (state.StartsWith("22", StringComparison.Ordinal) || state.StartsWith("23", StringComparison.Ordinal))
        || (Autheris.Application.Common.DataAccessErrorClassifier.Describe(ex).ErrorNumber is { } number && SqlServerRowErrors.Contains(number))
        || Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex) == Autheris.Application.Common.DataAccessErrorKind.StatementRejected;
}
