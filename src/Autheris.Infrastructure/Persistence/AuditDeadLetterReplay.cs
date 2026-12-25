using System.Data.Common;
using System.Threading.Channels;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Brings stored audit dead letters back into the hash chain.</summary>
internal static class AuditDeadLetterReplay
{
    /// <summary>
    /// Appends stored dead letters to the chain, oldest first. Each batch is claimed by deleting its row in the transaction that appends it, so
    /// two replicas never append the same batch. A batch the store refuses for its content stays stored and does not hold up the others; any
    /// other failure ends the run.
    /// </summary>
    public static async Task<int> ReplayAsync(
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

/// <summary>
/// The waiting side of the audit processor. While the pipeline is faulted no entry is accepted, so the processor itself finds out when the store
/// is back: it replays the dead letters at an interval, and the first run that ends clears the fault. One run follows the start for what an
/// earlier process left.
/// </summary>
internal sealed class AuditDeadLetterRetry
{
    private const int BatchesPerRun = 100;
    private long _lastRunAt = Environment.TickCount64;
    private bool _replayed;

    internal TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>True when the channel has entries, false when it is completed.</summary>
    internal async Task<bool> WaitAsync(
        ChannelReader<AuditLogEntry> reader,
        Func<bool> isFaulted,
        Action clearFault,
        Func<int, CancellationToken, Task<int>> replayAsync,
        ILogger? logger,
        CancellationToken ct)
    {
        var pending = reader.WaitToReadAsync(ct).AsTask();
        while (isFaulted() || !_replayed)
        {
            var sinceLast = TimeSpan.FromMilliseconds(Environment.TickCount64 - _lastRunAt);
            if (sinceLast >= Interval)
            {
                await RunAsync(isFaulted, clearFault, replayAsync, logger, ct).ConfigureAwait(false);
                _lastRunAt = Environment.TickCount64;
                continue;
            }

            try
            {
                return await pending.WaitAsync(Interval - sinceLast, ct).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }

        return await pending.ConfigureAwait(false);
    }

    private async Task RunAsync(
        Func<bool> isFaulted, Action clearFault, Func<int, CancellationToken, Task<int>> replayAsync, ILogger? logger, CancellationToken ct)
    {
        try
        {
            while (await replayAsync(BatchesPerRun, ct).ConfigureAwait(false) == BatchesPerRun)
            {
            }

            _replayed = true;
            if (isFaulted())
            {
                clearFault();
                AuditSqlCore.LogPipelineRecovered(logger);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning("Audit dead letters could not be replayed ({Reason}); the next attempt follows.", AuditDeadLetterSerializer.FormatSafeReason(ex));
        }
    }
}
