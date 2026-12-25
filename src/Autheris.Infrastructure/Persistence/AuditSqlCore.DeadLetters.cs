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
    /// <summary>
    /// Appends stored dead letters to the chain, oldest first. Each batch is claimed by deleting its row in the transaction that appends it, so
    /// two replicas never append the same batch. A batch the store refuses for its content stays stored and does not hold up the others; any
    /// other failure ends the run.
    /// </summary>
    public static async Task<int> ReplayDeadLettersAsync(
        DbConnection conn,
        IGovernanceSqlDialect dialect,
        int maxBatches,
        Func<DbTransaction, IReadOnlyList<AuditLogEntry>, CancellationToken, Task> appendAndCommitAsync,
        ILogger? logger,
        CancellationToken ct)
    {
        var stored = new List<(string Id, string BatchJson)>();
        await using (var selectCmd = conn.CreateCommand())
        {
            selectCmd.CommandText = dialect is SqlServerGovernanceDialect
                ? "SELECT TOP (@lim) id, batch_json FROM dbo.AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC"
                : "SELECT id, batch_json FROM AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC LIMIT @lim";
            selectCmd.AddBound("@lim", maxBatches, System.Data.DbType.Int32);
            await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                stored.Add((reader.GetString(0), reader.GetString(1)));
            }
        }

        int replayed = 0;
        foreach (var (id, batchJson) in stored)
        {
            await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
            try
            {
                await using var claim = conn.CreateCommand();
                claim.Transaction = tx;
                claim.CommandText = dialect is SqlServerGovernanceDialect
                    ? "DELETE FROM dbo.AUDIT_DEAD_LETTER WHERE id = @id"
                    : "DELETE FROM AUDIT_DEAD_LETTER WHERE id = @id";
                claim.AddBound("@id", id, System.Data.DbType.String);
                if (await claim.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 0)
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

    /// <summary>The store works and rejects the row itself: a value (class 22) or a constraint (class 23).</summary>
    private static bool IsRefusedForItsContent(DbException ex) =>
        ex.SqlState is { Length: 5 } state && (state.StartsWith("22", StringComparison.Ordinal) || state.StartsWith("23", StringComparison.Ordinal))
        || Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex) == Autheris.Application.Common.DataAccessErrorKind.StatementRejected;
}
