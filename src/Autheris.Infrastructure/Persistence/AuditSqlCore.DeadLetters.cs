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
    /// same batch. A batch the store refuses for its content stays stored and does not hold up the others; any other failure ends the run.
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
        foreach (var id in ids)
        {
            if (replayed == maxBatches)
            {
                break;
            }

            await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
            try
            {
                await using var claim = conn.CreateCommand();
                claim.Transaction = tx;
                claim.CommandText = sqlServer
                    ? "DELETE FROM dbo.AUDIT_DEAD_LETTER OUTPUT DELETED.batch_json WHERE id = @id"
                    : "DELETE FROM AUDIT_DEAD_LETTER WHERE id = @id RETURNING batch_json";
                claim.AddBound("@id", id, System.Data.DbType.String);
                if (await claim.ExecuteScalarAsync(ct).ConfigureAwait(false) is not string batchJson)
                {
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    continue;
                }

                await appendAndCommitAsync(tx, AuditDeadLetterSerializer.PrepareReplayBatch(AuditDeadLetterSerializer.DeserializeBatch(batchJson)), ct).ConfigureAwait(false);
                replayed++;
            }
            catch (Exception ex) when (ex is System.Text.Json.JsonException || (ex is DbException db && IsRefusedForItsContent(db)))
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                logger?.LogError("Audit dead letter {Id} cannot be appended to the chain ({Reason}); it stays stored.", id, AuditDeadLetterSerializer.FormatSafeReason(ex));
            }
        }

        return replayed;
    }

    /// <summary>The store works and rejects the row itself: a value (SQLSTATE class 22) or a constraint (class 23), or the same as a number.</summary>
    private static bool IsRefusedForItsContent(DbException ex) =>
        ex.SqlState is { Length: 5 } state && (state.StartsWith("22", StringComparison.Ordinal) || state.StartsWith("23", StringComparison.Ordinal))
        || (Autheris.Application.Common.DataAccessErrorClassifier.Describe(ex).ErrorNumber is { } number && SqlServerRowErrors.Contains(number))
        || Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex) == Autheris.Application.Common.DataAccessErrorKind.StatementRejected;
}
