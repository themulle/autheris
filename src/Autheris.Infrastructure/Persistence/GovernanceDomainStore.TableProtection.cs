using System.Data;
using System.Data.Common;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Protection;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

public sealed partial class GovernanceDomainStore
{
    private sealed record ValidatedTableWrite(
        TableProtectionWrite Write,
        string Tenant,
        string TableId,
        int Rank,
        ObjectProtection Protection);

    private sealed record TableApply(TableProtectionWriteResult Result, bool Publish, long? Epoch);

    /// <inheritdoc />
    public async Task<TableProtectionWriteResult> ApplyTableProtectionAsync(TableProtectionWrite write, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        var v = ValidateTableWrite(write);
        if (write.DryRun && _ambientTx.Value is not null)
        {
            throw new InvalidOperationException("A dry run cannot run inside an ambient transaction: it would have to roll back the caller's work.");
        }

        var now = write.At.ToUniversalTime();
        var applied = await RunInTxAsync(async (conn, tx) =>
        {
            var outcome = await WithBoundedLockWaitAsync(conn, tx, () => ApplyLockedTableWriteAsync(conn, tx, v, now, ct), ct).ConfigureAwait(false);
            return (!write.DryRun, outcome);
        }, ct).ConfigureAwait(false);

        if (applied is { Publish: true, Epoch: { } epoch })
        {
            await NotifyChangedAsync(v.Tenant, epoch, write.TableId, now).ConfigureAwait(false);
        }

        return applied.Result;
    }

    /// <summary>
    /// The stored table protection row (class, mask, source) for the entity tag of the dataset settings; read on the caller's connection and
    /// transaction. Only the row of <paramref name="tenant"/> is read; another tenant's row never shows.
    /// </summary>
    internal static async Task<ObjectProtection?> ReadTableProtectionRowAsync(DbConnection conn, DbTransaction? tx, TenantId tenant, Guid tableId, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = ColumnClassificationSql.ReadTableProtectionSnapshotSql;
        cmd.AddBound("@tenantId", tenant.Value);
        cmd.AddBound("@tableId", tableId.ToString("D"));
        cmd.AddBound("@col", string.Empty);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false)
            ? new ObjectProtection(
                reader.IsDBNull(0) ? null : ProtectionClassExtensions.ParseOrConfidential(reader.GetString(0)),
                reader.IsDBNull(1) ? null : reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2))
            : null;
    }

    /// <summary>
    /// Runs the table protection statements on a transaction the caller owns (the combined dataset settings write). The caller commits or
    /// rolls back and publishes the returned epoch after the commit; nothing is committed or notified here.
    /// </summary>
    internal async Task<(TableProtectionWriteResult Result, long? Epoch)> ApplyTableProtectionInOpenTxAsync(
        DbConnection conn, DbTransaction tx, TableProtectionWrite write, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(write);
        var v = ValidateTableWrite(write);
        var outcome = await WithBoundedLockWaitAsync(
            conn, tx, () => ApplyLockedTableWriteAsync(conn, tx, v, write.At.ToUniversalTime(), ct), ct).ConfigureAwait(false);
        return (outcome.Result, outcome.Publish ? outcome.Epoch : null);
    }

    private async Task<TableApply> ApplyLockedTableWriteAsync(DbConnection conn, DbTransaction tx, ValidatedTableWrite v, DateTimeOffset now, CancellationToken ct)
    {
        await using (var lockCmd = TableCmd(conn, tx, v, now, IsSqlServer ? ColumnClassificationSql.LockTableSsSql : ColumnClassificationSql.LockTablePgSql))
        await using (var reader = await lockCmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                return new TableApply(TableProtectionWriteResult.NotFound, false, null);
            }
        }

        // The read below feeds the audit record and the NoChange label only; the precedence decision is made by the write statement itself.
        ObjectProtection? before = null;
        await using (var readBefore = TableCmd(conn, tx, v, now, ColumnClassificationSql.ReadProtectionSql))
        await using (var reader = await readBefore.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                before = new ObjectProtection(
                    reader.IsDBNull(0) ? null : ProtectionClassExtensions.ParseOrConfidential(reader.GetString(0)),
                    reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(2) ? null : reader.GetString(2));
            }
        }

        var target = v.Protection;
        var clear = target.Class is null && target.MaskCategory is null;
        int affected;
        if (clear)
        {
            await using var delete = TableCmd(conn, tx, v, now, ColumnClassificationSql.DeleteTableProtectionSql);
            affected = await delete.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await using var upsert = TableCmd(conn, tx, v, now, IsSqlServer ? ColumnClassificationSql.UpsertTableProtectionSsSql : ColumnClassificationSql.UpsertTableProtectionPgSql);
            upsert.AddBound("@protectionClass", (object?)target.Class?.ToCanonicalName() ?? DBNull.Value, DbType.String);
            upsert.AddBound("@maskCategory", (object?)target.MaskCategory ?? DBNull.Value, DbType.String);
            affected = await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (affected == 0)
        {
            // Deleting a row that does not exist is no change; any other zero-row write means a higher-ranked source owns the row.
            var outcome = clear && before is null ? ColumnWriteOutcome.NoChange : ColumnWriteOutcome.SkippedByPrecedence;
            return new TableApply(new TableProtectionWriteResult(outcome, before, before?.Source, [], []), false, null);
        }

        var (cleared, kept) = await CleanRedundantColumnsAsync(conn, tx, v, now, ct).ConfigureAwait(false);
        var unchanged = cleared.Count == 0
            && (clear
                ? before is null
                : before is not null && before.Class == target.Class && before.MaskCategory == target.MaskCategory
                    && string.Equals(before.Source, v.Write.Source, StringComparison.Ordinal));
        var result = new TableProtectionWriteResult(unchanged ? ColumnWriteOutcome.NoChange : ColumnWriteOutcome.Applied, before, before?.Source, cleared, kept);
        if (unchanged || v.Write.DryRun)
        {
            return new TableApply(result, false, null);
        }

        var epoch = await BumpEpochInTxAsync(conn, tx, v.Tenant, now, ct).ConfigureAwait(false);
        return new TableApply(result, true, epoch);
    }

    /// <summary>
    /// Removes the column overrides the new declared table class made redundant. The candidates are read here, inside the transaction and
    /// after the table lock; each cleanup statement re-checks rank, own source and redundancy itself, and a candidate it leaves alone
    /// (a higher-ranked row) is reported as kept.
    /// </summary>
    private async Task<(List<string> Cleared, List<string> Kept)> CleanRedundantColumnsAsync(
        DbConnection conn, DbTransaction tx, ValidatedTableWrite v, DateTimeOffset now, CancellationToken ct)
    {
        var candidates = new List<string>();
        await using (var read = TableCmd(conn, tx, v, now, ColumnClassificationSql.ReadColumnOverridesSql))
        await using (var reader = await read.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (ProtectionClassExtensions.ParseOrConfidential(reader.GetString(1)) <= v.Write.DeclaredClass)
                {
                    candidates.Add(reader.GetString(0));
                }
            }
        }

        var cleared = new List<string>();
        var kept = new List<string>();
        foreach (var column in candidates)
        {
            var rows = 0;
            await using (var clearClass = TableCmd(conn, tx, v, now, ColumnClassificationSql.ClearRedundantColumnClassSql))
            {
                clearClass.AddBound("@columnName", column);
                rows += await clearClass.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using (var deleteEmpty = TableCmd(conn, tx, v, now, ColumnClassificationSql.DeleteRedundantColumnProtectionSql))
            {
                deleteEmpty.AddBound("@columnName", column);
                rows += await deleteEmpty.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            (rows > 0 ? cleared : kept).Add(column);
        }

        cleared.Sort(StringComparer.Ordinal);
        kept.Sort(StringComparer.Ordinal);
        return (cleared, kept);
    }

    private static DbCommand TableCmd(DbConnection conn, DbTransaction tx, ValidatedTableWrite v, DateTimeOffset now, string sql)
    {
        var w = v.Write;
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.AddBound("@tenantId", v.Tenant);
        cmd.AddBound("@tableId", v.TableId);
        cmd.AddBound("@col", string.Empty);
        cmd.AddBound("@source", w.Source);
        cmd.AddBound("@by", w.Actor);
        cmd.AddBound("@updatedBy", w.Actor);
        cmd.AddBound("@at", now, DbType.DateTimeOffset);
        cmd.AddBound("@updatedAt", now, DbType.DateTimeOffset);
        cmd.AddBound("@rank", v.Rank, DbType.Int32);
        cmd.AddBound("@ownOnly", w.OwnSourceRemovalsOnly ? 1 : 0, DbType.Int32);
        cmd.AddBound("@declared", (int)w.DeclaredClass, DbType.Int32);
        return cmd;
    }

    private static ValidatedTableWrite ValidateTableWrite(TableProtectionWrite w)
    {
        var tenant = RequireTableScope(w.Tenant, w.TableId, GovernanceTable.ObjectProtection);
        var source = RequireBounded(w.Source, 16, nameof(w.Source));
        if (!ClassificationSource.IsKnown(source))
        {
            throw new ArgumentException("Source must be ADMIN, OWNER, PROPOSAL or INGESTION.", nameof(w));
        }

        var actor = RequireBounded(w.Actor, 256, nameof(w.Actor));
        ArgumentNullException.ThrowIfNull(w.Protection);
        var mask = ProtectionWriteValidator.ValidateMaskCategory(w.Protection.MaskCategory);
        if (!mask.IsValid)
        {
            throw new ArgumentException(mask.ErrorMessage, nameof(w));
        }

        var protection = new ObjectProtection(w.Protection.Class?.NormalizeOrConfidential(), mask.NormalizedProtection?.MaskCategory);
        return new ValidatedTableWrite(
            w with { Source = source, Actor = actor, DeclaredClass = w.DeclaredClass.NormalizeOrConfidential() },
            tenant,
            w.TableId.ToString("D"),
            ClassificationSource.Rank(source),
            protection);
    }
}
