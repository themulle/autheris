namespace Autheris.Infrastructure.Persistence.Catalog;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;

internal static partial class CatalogBatchUpsertHelper
{
    /// <summary>A stored global column mask override as it is persisted, so a write can leave it alone or carry it verbatim.</summary>
    internal sealed record StoredMaskOverride(string Function, string? ParamsJson, string? KeyRef, string CatalogText);

    private const string VisibleCatalogText = "VISIBLE";

    /// <summary>
    /// The one merge of a write with the stored governance state (<see cref="CatalogGovernanceRatchet.Merge(TableMetadata, TableMetadata?)"/>),
    /// run on the rows this transaction has locked and read, so it never depends on a read that happened before the lock. A new table
    /// is written as requested. When single column or mask rows cannot be read, the write replaces those rows, while the table's own state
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
                merged[i] = incoming;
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
    /// without a wanted mask is removed only by a replace write; every other write keeps it.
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
            if (stored is not null && merged.WriteIntent.Mode == CatalogWriteMode.Replace)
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
