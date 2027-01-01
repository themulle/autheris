namespace Autheris.Infrastructure.Persistence.Catalog;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Exceptions;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Approved texts that are written and decided in the transaction of a catalog write. The write locks the tables first, then the decision compares each
/// text with the locked state, records the decision and returns the tables to write, so a decision and its write are stored together or not at all.
/// </summary>
internal interface IReviewedTextDecision
{
    /// <summary>
    /// Decides on the locked tables. A retried transaction calls it again, so nothing is kept from an earlier call. The result has one entry per table of
    /// <paramref name="stored"/>, in the same order.
    /// </summary>
    Task<TableMetadata[]> DecideAsync(DbConnection conn, DbTransaction tx, IReadOnlyList<TableMetadata> stored, CancellationToken ct);

    /// <summary>The audit entries of the decisions; they commit with them.</summary>
    IReadOnlyList<AuditLogEntry> Audit { get; }
}

internal static partial class CatalogBatchUpsertHelper
{
    private const int MaxTablesPerChunk = 500;

    /// <summary>Most tables one transaction names: three parameters each, within the parameter limit of the engine.</summary>
    internal static int TablesPerChunk(IGovernanceSqlDialect dialect) => Math.Clamp(
        dialect.ParameterBudget.CalculateEffectiveChunkSize(MaxTablesPerChunk, 3, 0, dialect.Select(DatabaseDialect.PostgreSql, DatabaseDialect.SqlServer), 50), 1, MaxTablesPerChunk);

    /// <summary>True for a conflict a retry of the transaction resolves. A unique violation counts: a concurrent writer committed the same natural key.</summary>
    internal static bool IsTransientConflict(IGovernanceSqlDialect dialect, Exception ex) =>
        ex is DbException dbEx && (dialect.IsTransient(dbEx) || dialect.IsUniqueViolation(dbEx) || dbEx.IsTransient || dbEx.SqlState is "40001" or "40P01");

    private static Task<TableMetadata[]> DecideReviewAsync(
        DbConnection conn,
        DbTransaction tx,
        TableMetadata[] merged,
        Dictionary<NormalizedIdentifierKey, Table> existingTables,
        IReviewedTextDecision? review,
        CancellationToken ct)
    {
        if (review is null)
        {
            return Task.FromResult(merged);
        }

        // An approved text never creates a table: one that was removed since it was read stops the chunk.
        var missing = merged.FirstOrDefault(m => !existingTables.ContainsKey(NormalizedIdentifierKey.From(m.Identifier)));
        return missing is null ? review.DecideAsync(conn, tx, merged, ct) : throw new TableMetadataUnavailableException(missing.Identifier);
    }

    /// <summary>Commits the chunk, with the audit entries of a review in the same transaction.</summary>
    private static async Task CommitAsync(IGovernanceDbSession repo, DbTransaction tx, IReviewedTextDecision? review, CancellationToken ct)
    {
        if (review is null)
        {
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return;
        }

        try
        {
            foreach (var entry in review.Audit)
            {
                await repo.EnlistAuditEventAsync(entry, tx, ct).ConfigureAwait(false);
            }

            await repo.CommitTransactionAsync(tx, ct).ConfigureAwait(false);
        }
        catch
        {
            await repo.RollbackTransactionAsync(tx, CancellationToken.None).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>A stored global column mask override as it is persisted, so a write can leave it alone or carry it verbatim.</summary>
    internal sealed record StoredMaskOverride(string Function, string? ParamsJson, string? KeyRef, string CatalogText);

    private const string VisibleCatalogText = "VISIBLE";

    /// <summary>
    /// The one merge of a write with the stored governance state (<see cref="CatalogGovernanceRatchet.Merge(TableMetadata, TableMetadata?)"/>),
    /// run on the rows this transaction has locked and read, so it never depends on a read that happened before the lock. A new table
    /// is written as requested, without a record of approvals. When single column or mask rows cannot be read, the write replaces those rows, while the table's own state
    /// (activation and lifecycle, required filters, group size) and every readable row are still merged.
    /// </summary>
    private static TableMetadata[] MergeWithStoredState(
        IReadOnlyList<TableMetadata> requested,
        Dictionary<NormalizedIdentifierKey, Table> existingTables,
        ChunkColumnKeySnapshot before)
    {
        var merged = new TableMetadata[requested.Count];
        for (var i = 0; i < requested.Count; i++)
        {
            var incoming = requested[i];
            if (!existingTables.TryGetValue(NormalizedIdentifierKey.From(incoming.Identifier), out var stored))
            {
                merged[i] = CatalogGovernanceRatchet.Merge(incoming, null);
                continue;
            }

            var existing = new TableMetadata
            {
                Identifier = incoming.Identifier,
                Table = stored,
                Columns = before.ColumnsByTable.TryGetValue(stored.Id, out var columns) ? columns : [],
                ColumnMaskingRules = before.MasksByTable.TryGetValue(stored.Id, out var masks)
                    ? masks
                    : new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase),
                ColumnClassifications = ClassificationsOf(before, stored.Id)
            };
            merged[i] = CatalogGovernanceRatchet.Merge(incoming, existing);
        }

        return merged;
    }

    /// <summary>The stored global mask override of every column of the given tables, keyed by column id.</summary>
    private static async Task<Dictionary<Guid, StoredMaskOverride>> LoadGlobalMaskOverridesAsync(
        IGovernanceDbSession repo,
        DbConnection conn,
        DbTransaction tx,
        IReadOnlyList<Guid> tableIds,
        CancellationToken ct)
    {
        var result = new Dictionary<Guid, StoredMaskOverride>();
        if (tableIds.Count == 0)
        {
            return result;
        }

        var idStrings = new string[tableIds.Count];
        for (var i = 0; i < tableIds.Count; i++)
        {
            idStrings[i] = tableIds[i].ToString();
        }

        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT m.table_column_id, m.mask_function, m.params_json, m.key_ref, m.catalog_text FROM COLUMN_MASK_OVERRIDES m " +
            "INNER JOIN TABLE_COLUMNS c ON c.id = m.table_column_id WHERE m.scope = '*' AND m.code IS NULL AND c.table_id IN (" +
            ConsentSqlCore.BindIdInClause(cmd, "tid", idStrings) + ")";
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            if (!Guid.TryParse(Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture), out var columnId))
            {
                continue;
            }

            result[columnId] = new StoredMaskOverride(
                reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.IsDBNull(4) ? VisibleCatalogText : reader.GetString(4));
        }

        return result;
    }

    /// <summary>
    /// Plans the global mask override row of one column. A stored row that already holds the wanted mask is neither deleted nor rewritten.
    /// A changed row keeps its catalog text unless the caller set one (<see cref="TableMetadata.ColumnMaskOverrides"/> of the request). A row
    /// without a wanted mask is removed only by a replace write or as the mask of an undecided column the write releases; every other write keeps it.
    /// </summary>
    private static void PlanMaskOverride(
        Guid columnId,
        string columnName,
        TableMetadata merged,
        TableMetadata requested,
        Dictionary<Guid, StoredMaskOverride> storedMasks,
        List<Guid> deleteColumnIds,
        List<CatalogBatchSqlBuilder.MaskOverrideInsertRow> insertRows)
    {
        storedMasks.TryGetValue(columnId, out var stored);
        if (!merged.ColumnMaskingRules.TryGetValue(columnName, out var rule))
        {
            if (stored is not null && (merged.WriteIntent.Mode == CatalogWriteMode.Replace || IsReleased(merged.WriteIntent, columnName, stored)))
            {
                deleteColumnIds.Add(columnId);
            }

            return;
        }

        var callerText = CallerCatalogText(requested, columnName);
        var catalogText = callerText ?? stored?.CatalogText ?? VisibleCatalogText;
        if (stored is not null)
        {
            if (string.Equals(catalogText, stored.CatalogText, StringComparison.Ordinal) && HoldsMask(stored, rule))
            {
                return;
            }

            deleteColumnIds.Add(columnId);
        }

        var (functionCode, paramsJson, keyRef) = MaskingRuleOverrideMapper.FromRule(rule);
        insertRows.Add(new CatalogBatchSqlBuilder.MaskOverrideInsertRow(columnId, functionCode, paramsJson, keyRef, catalogText));
    }

    private static bool IsReleased(CatalogWriteIntent intent, string columnName, StoredMaskOverride stored) =>
        intent.ReleasedColumns.Contains(columnName, StringComparer.OrdinalIgnoreCase) &&
        string.Equals(stored.ParamsJson, UndecidedColumnMask.StoredParams, StringComparison.Ordinal);

    private static bool HoldsMask(StoredMaskOverride stored, MaskingRule rule)
    {
        try
        {
            return MaskingRuleOverrideMapper.PersistsToSameMask(
                MaskingRuleOverrideMapper.ToRule(stored.Function, stored.ParamsJson, stored.KeyRef, Guid.Empty), rule);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string? CallerCatalogText(TableMetadata requested, string columnName) =>
        requested.ColumnMaskOverrides.TryGetValue(columnName, out var overrides) &&
        overrides.FirstOrDefault(static o => ClassificationScopes.IsGlobal(o.Scope) && o.Code is null) is { } found
            ? ClassificationCatalogTextVisibilities.ToCode(found.CatalogText)
            : null;
}
