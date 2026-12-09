using System.Data;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Protection;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence.Dialects;

namespace Autheris.Infrastructure.Persistence;

public sealed partial class GovernanceDomainStore : IColumnClassificationStore
{
    private const int MaxColumnWriteCodes = 64;

    private sealed record ColumnApply(
        ColumnClassificationWriteResult Result,
        bool Publish,
        long? Epoch,
        string? EpochTenant,
        Guid? TableId,
        ColumnCatalogBump? Bump);

    private sealed record ValidatedColumnWrite(
        ColumnClassificationWrite Write,
        string? ProtectionTenant,
        string BlockTenant,
        bool IsGlobal,
        int Rank,
        string? EpochTenant,
        IReadOnlyList<string>? SetCodes,
        IReadOnlyList<string> AddCodes,
        IReadOnlyList<string> RemoveCodes,
        ProtectionEdit? Protection);

    /// <inheritdoc />
    public async Task<ColumnClassificationWriteResult> ApplyAsync(ColumnClassificationWrite write, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(write);
        var catalogWriter = _columnCatalogWriter
            ?? throw new NotSupportedException("Column classification writes need an IColumnCatalogVersionWriter; none is registered (fail closed).");
        var v = ValidateColumnWrite(write);
        if (write.DryRun && _ambientTx.Value is not null)
        {
            throw new InvalidOperationException("A dry run cannot run inside an ambient transaction: it would have to roll back the caller's work.");
        }

        var now = write.At.ToUniversalTime();
        var applied = await RunInTxAsync(async (conn, tx) =>
        {
            var outcome = await ApplyColumnWriteAsync(conn, tx, v, catalogWriter, now, ct).ConfigureAwait(false);
            return (!write.DryRun, outcome);
        }, ct).ConfigureAwait(false);

        if (applied.Publish)
        {
            if (applied is { Epoch: { } epoch, EpochTenant: { } epochTenant })
            {
                await NotifyChangedAsync(epochTenant, epoch, applied.TableId, now).ConfigureAwait(false);
            }

            await AfterCommitAsync(() => catalogWriter.PublishAsync(applied.Bump!.Value, write.Scope, CancellationToken.None)).ConfigureAwait(false);
        }

        return applied.Result;
    }

    private async Task AfterCommitAsync(Func<Task> action)
    {
        if (_ambientTx.Value is { } state)
        {
            state.AfterCommit.Add(action);
            return;
        }

        await action().ConfigureAwait(false);
    }

    private Task<ColumnApply> ApplyColumnWriteAsync(
        DbConnection conn, DbTransaction tx, ValidatedColumnWrite v, IColumnCatalogVersionWriter catalogWriter, DateTimeOffset now, CancellationToken ct) =>
        WithBoundedLockWaitAsync(conn, tx, () => ApplyLockedColumnWriteAsync(conn, tx, v, catalogWriter, now, ct), ct);

    /// <summary>
    /// Bounds the lock wait of the locked section (a timeout or deadlock propagates, it is never turned into a skip) and, on SQL Server where
    /// the setting is session scoped, hands the pooled connection (or the ambient transaction) back with its previous lock timeout.
    /// </summary>
    private async Task<T> WithBoundedLockWaitAsync<T>(DbConnection conn, DbTransaction tx, Func<Task<T>> locked, CancellationToken ct)
    {
        long? previousTimeout = null;
        if (IsSqlServer)
        {
            await using var read = conn.CreateCommand();
            read.Transaction = tx;
            read.CommandText = ColumnClassificationSql.ReadLockTimeoutSsSql;
            var raw = await read.ExecuteScalarAsync(ct).ConfigureAwait(false);
            previousTimeout = raw is null or DBNull ? -1 : Convert.ToInt64(raw, CultureInfo.InvariantCulture);
        }

        await using (var timeout = conn.CreateCommand())
        {
            timeout.Transaction = tx;
            timeout.CommandText = IsSqlServer ? ColumnClassificationSql.SetLockTimeoutSsSql : ColumnClassificationSql.SetLockTimeoutPgSql;
            await timeout.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        try
        {
            return await locked().ConfigureAwait(false);
        }
        finally
        {
            if (previousTimeout is { } previous)
            {
                // The session keeps the lock timeout after the transaction; hand the pooled connection (or the ambient transaction) back unchanged.
                try
                {
                    await using var restore = conn.CreateCommand();
                    restore.Transaction = tx;
                    restore.CommandText = ColumnClassificationSql.RestoreLockTimeoutSsSql(previous);
                    await restore.ExecuteNonQueryAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is DbException or InvalidOperationException)
                {
                    // The connection or transaction is already gone (for example a deadlock victim rolled back by
                    // the server); the original failure propagates.
                }
            }
        }
    }

    private async Task<ColumnApply> ApplyLockedColumnWriteAsync(
        DbConnection conn, DbTransaction tx, ValidatedColumnWrite v, IColumnCatalogVersionWriter catalogWriter, DateTimeOffset now, CancellationToken ct)
    {
        var w = v.Write;
        string tableIdText;
        string column;
        await using (var lockCmd = ColumnCmd(conn, tx, v, now, IsSqlServer ? ColumnClassificationSql.LockColumnSsSql : ColumnClassificationSql.LockColumnPgSql))
        await using (var reader = await lockCmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                return new ColumnApply(
                    new ColumnClassificationWriteResult(ColumnWriteOutcome.ColumnNotFound, ColumnClassificationState.Empty, ColumnClassificationState.Empty),
                    false, null, null, null, null);
            }

            tableIdText = reader.GetString(0);
            column = reader.GetString(1);
        }

        // The read below feeds the audit record only; the precedence decision is made by the write statements themselves.
        var before = await ReadColumnStateAsync(conn, tx, v, tableIdText, column, now, ct).ConfigureAwait(false);

        if (v.SetCodes is not null)
        {
            foreach (var code in v.SetCodes)
            {
                await ExecColumnWriteAsync(conn, tx, v, tableIdText, column, now, IsSqlServer ? ColumnClassificationSql.UpsertCodeSsSql : ColumnClassificationSql.UpsertCodePgSql, ct, ("@code", code)).ConfigureAwait(false);
            }

            await using var del = ColumnCmd(conn, tx, v, now, null, tableIdText, column);
            var names = new string[v.SetCodes.Count];
            for (var i = 0; i < names.Length; i++)
            {
                names[i] = "@keep" + i.ToString(CultureInfo.InvariantCulture);
                del.AddBound(names[i], v.SetCodes[i]);
            }

            del.CommandText = ColumnClassificationSql.DeleteCodesNotInPrefix
                + (names.Length > 0 ? " AND code NOT IN (" + string.Join(",", names) + ")" : string.Empty)
                + ColumnClassificationSql.DeleteCodesGuardSuffix;
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        foreach (var code in v.AddCodes)
        {
            await ExecColumnWriteAsync(conn, tx, v, tableIdText, column, now, IsSqlServer ? ColumnClassificationSql.UpsertCodeSsSql : ColumnClassificationSql.UpsertCodePgSql, ct, ("@code", code)).ConfigureAwait(false);
        }

        foreach (var code in v.RemoveCodes)
        {
            await ExecColumnWriteAsync(conn, tx, v, tableIdText, column, now, ColumnClassificationSql.DeleteCodeSql, ct, ("@code", code)).ConfigureAwait(false);
        }

        if (v.Protection is { } protection)
        {
            if (protection.Class is null && protection.MaskCategory is null)
            {
                await ExecColumnWriteAsync(conn, tx, v, tableIdText, column, now, ColumnClassificationSql.DeleteProtectionSql, ct).ConfigureAwait(false);
            }
            else
            {
                await ExecColumnWriteAsync(
                    conn, tx, v, tableIdText, column, now, IsSqlServer ? ColumnClassificationSql.UpsertProtectionSsSql : ColumnClassificationSql.UpsertProtectionPgSql, ct,
                    ("@protectionClass", (object?)protection.Class?.ToCanonicalName() ?? DBNull.Value),
                    ("@maskCategory", (object?)protection.MaskCategory ?? DBNull.Value)).ConfigureAwait(false);
            }
        }

        // Label only: the write statements already skipped every row when a higher-ranked row exists, and the rows written here never raise that rank.
        if (v.Rank < ClassificationSource.ManualRank)
        {
            await using var probe = ColumnCmd(conn, tx, v, now, ColumnClassificationSql.BlockedProbeSql, tableIdText, column);
            var blocked = await probe.ExecuteScalarAsync(ct).ConfigureAwait(false);
            if (blocked is not null and not DBNull && Convert.ToInt64(blocked, CultureInfo.InvariantCulture) != 0)
            {
                return new ColumnApply(new ColumnClassificationWriteResult(ColumnWriteOutcome.SkippedByPrecedence, before, before), false, null, null, null, null);
            }
        }

        var after = await ReadColumnStateAsync(conn, tx, v, tableIdText, column, now, ct).ConfigureAwait(false);
        if (StateEquals(before, after))
        {
            return new ColumnApply(new ColumnClassificationWriteResult(ColumnWriteOutcome.NoChange, before, after), false, null, null, null, null);
        }

        var result = new ColumnClassificationWriteResult(ColumnWriteOutcome.Applied, before, after);
        if (w.DryRun)
        {
            return new ColumnApply(result, false, null, null, null, null);
        }

        long? epoch = null;
        if (v.EpochTenant is not null)
        {
            epoch = await BumpEpochInTxAsync(conn, tx, v.EpochTenant, now, ct).ConfigureAwait(false);
        }

        var bump = await catalogWriter.BumpInTxAsync(conn, tx, w.TableColumnId, ct).ConfigureAwait(false);
        return new ColumnApply(result, true, epoch, v.EpochTenant, Guid.TryParse(tableIdText, out var tableGuid) ? tableGuid : null, bump);
    }

    private async Task ExecColumnWriteAsync(
        DbConnection conn, DbTransaction tx, ValidatedColumnWrite v, string tableId, string column, DateTimeOffset now, string sql, CancellationToken ct,
        params (string Name, object Value)[] extra)
    {
        await using var cmd = ColumnCmd(conn, tx, v, now, sql, tableId, column);
        foreach (var (name, value) in extra)
        {
            cmd.AddBound(name, value, value is string ? DbType.String : null);
        }

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static DbCommand ColumnCmd(DbConnection conn, DbTransaction tx, ValidatedColumnWrite v, DateTimeOffset now, string? sql, string? tableId = null, string? column = null)
    {
        var w = v.Write;
        var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        if (sql is not null)
        {
            cmd.CommandText = sql;
        }

        cmd.AddBound("@colId", w.TableColumnId);
        cmd.AddBound("@scope", w.Scope);
        cmd.AddBound("@source", w.Source);
        cmd.AddBound("@by", w.Actor);
        cmd.AddBound("@at", now, DbType.DateTimeOffset);
        cmd.AddBound("@rank", v.Rank, DbType.Int32);
        cmd.AddBound("@global", v.IsGlobal ? 1 : 0, DbType.Int32);
        cmd.AddBound("@ownOnly", w.OwnSourceRemovalsOnly ? 1 : 0, DbType.Int32);
        cmd.AddBound("@blockTenant", v.BlockTenant);
        if (v.ProtectionTenant is not null)
        {
            cmd.AddBound("@tenantId", v.ProtectionTenant);
        }

        if (tableId is not null)
        {
            cmd.AddBound("@tableId", tableId);
            cmd.AddBound("@col", column);
        }

        return cmd;
    }

    private async Task<ColumnClassificationState> ReadColumnStateAsync(
        DbConnection conn, DbTransaction tx, ValidatedColumnWrite v, string tableId, string column, DateTimeOffset now, CancellationToken ct)
    {
        var codes = new List<(string Scope, string Code, string Source)>();
        await using (var cmd = ColumnCmd(conn, tx, v, now, ColumnClassificationSql.ReadCodesSql))
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                codes.Add((reader.GetString(0), reader.GetString(1), reader.GetString(2)));
            }
        }

        ObjectProtection? protection = null;
        if (v.ProtectionTenant is not null)
        {
            await using var cmd = ColumnCmd(conn, tx, v, now, ColumnClassificationSql.ReadProtectionSql, tableId, column);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                protection = new ObjectProtection(
                    reader.IsDBNull(0) ? null : ProtectionClassExtensions.ParseOrConfidential(reader.GetString(0)),
                    reader.IsDBNull(1) ? null : reader.GetString(1),
                    reader.IsDBNull(2) ? null : reader.GetString(2));
            }
        }

        return new ColumnClassificationState(codes, protection);
    }

    private static bool StateEquals(ColumnClassificationState a, ColumnClassificationState b) =>
        a.Protection == b.Protection && a.Codes.SequenceEqual(b.Codes);

    private static ValidatedColumnWrite ValidateColumnWrite(ColumnClassificationWrite w)
    {
        var colId = RequireBounded(w.TableColumnId, 128, nameof(w.TableColumnId));
        var scope = RequireBounded(w.Scope, 64, nameof(w.Scope));
        var isGlobal = ClassificationScopes.IsGlobal(scope);
        if (!isGlobal && !ClassificationScopes.IsValidTenantScope(scope))
        {
            throw new ArgumentException("Scope must be '*' or a valid tenant id.", nameof(w));
        }

        var source = RequireBounded(w.Source, 16, nameof(w.Source));
        if (!ClassificationSource.IsKnown(source))
        {
            throw new ArgumentException("Source must be ADMIN, OWNER, PROPOSAL or INGESTION.", nameof(w));
        }

        var actor = RequireBounded(w.Actor, 256, nameof(w.Actor));
        string? protectionTenant = null;
        if (w.Tenant is { } tenant)
        {
            protectionTenant = RequireTenant(tenant, GovernanceTable.ObjectProtection);
            if (!isGlobal && !string.Equals(scope, protectionTenant, StringComparison.Ordinal))
            {
                throw new ArgumentException("A tenant-scoped write must address the protection row of the same tenant.", nameof(w));
            }
        }

        var set = w.SetCodes is null ? null : NormalizeCodes(w.SetCodes, nameof(w.SetCodes));
        var add = NormalizeCodes(w.AddCodes ?? [], nameof(w.AddCodes));
        var remove = NormalizeCodes(w.RemoveCodes ?? [], nameof(w.RemoveCodes));
        if (set is not null && (add.Count > 0 || remove.Count > 0))
        {
            throw new ArgumentException("SetCodes cannot be combined with AddCodes or RemoveCodes.", nameof(w));
        }

        if (add.Intersect(remove, StringComparer.Ordinal).Any())
        {
            throw new ArgumentException("A code cannot be added and removed in the same write.", nameof(w));
        }

        if ((set?.Count ?? 0) + add.Count + remove.Count > MaxColumnWriteCodes)
        {
            throw new ArgumentException($"At most {MaxColumnWriteCodes} codes per write.", nameof(w));
        }

        ProtectionEdit? protection = null;
        if (w.Protection is { } edit)
        {
            if (protectionTenant is null)
            {
                throw new ArgumentException("A protection edit needs a tenant.", nameof(w));
            }

            var mask = ProtectionWriteValidator.ValidateMaskCategory(edit.MaskCategory);
            if (!mask.IsValid)
            {
                throw new ArgumentException(mask.ErrorMessage, nameof(w));
            }

            protection = new ProtectionEdit(edit.Class?.NormalizeOrConfidential(), mask.NormalizedProtection?.MaskCategory);
        }

        if (set is null && add.Count == 0 && remove.Count == 0 && protection is null)
        {
            throw new ArgumentException("A column write needs at least one part.", nameof(w));
        }

        var epochTenant = protectionTenant ?? (isGlobal ? null : scope);
        return new ValidatedColumnWrite(
            w with { TableColumnId = colId, Scope = scope, Source = source, Actor = actor },
            protectionTenant,
            protectionTenant ?? scope,
            isGlobal,
            ClassificationSource.Rank(source),
            epochTenant,
            set,
            add,
            remove,
            protection);
    }

    private static List<string> NormalizeCodes(IReadOnlyList<string> codes, string name) =>
        codes.Select(c => RequireBounded(c, 64, name)).Distinct(StringComparer.Ordinal).ToList();
}
