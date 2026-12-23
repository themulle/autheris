namespace Autheris.Infrastructure.Persistence.Catalog;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Chunked batch helpers for delta catalog queries, stale-only catalog loads, keyset-paged catalog reads,
/// and deferred <c>POLICY_EPOCHS.change_version</c> reconciliation.
/// Lives under <c>Persistence/Catalog</c> with parameterized predicates bounded by DB parameter limits.
/// </summary>
internal static class CatalogDeltaQueryHelper
{
    internal const int MaxIdentifiersPerChunk = 500;

    internal static async Task<IReadOnlyList<TableIdentifier>?> GetTablesChangedSinceAsync(
        IGovernanceDbSession repo,
        long sinceVersion,
        CancellationToken ct)
    {
        var changed = new List<TableIdentifier>();
        var seen = new HashSet<TableIdentifier>();

        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = GovernanceRepository.CatalogSql.SelectChangedTablesSinceSql;
        cmd.AddBound("@sinceVersion", sinceVersion, DbType.Int64);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            try
            {
                var identifier = new TableIdentifier(reader.GetString(0), reader.GetString(1), reader.GetString(2));
                if (seen.Add(identifier))
                {
                    changed.Add(identifier);
                }
            }
            catch (ArgumentException)
            {
                repo.LogCatalogNotice("A changed table entry in POLICY_EPOCHS has an invalid identifier and was skipped.");
            }
        }

        return changed;
    }

    internal static async Task<IReadOnlyList<TableMetadata>> GetTablesAsync(
        IGovernanceDbSession repo,
        IReadOnlyCollection<TableIdentifier> identifiers,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(identifiers);
        if (identifiers.Count == 0)
        {
            return Array.Empty<TableMetadata>();
        }

        var unique = new List<TableIdentifier>(identifiers.Count);
        var seen = new HashSet<TableIdentifier>();
        foreach (var id in identifiers)
        {
            if (seen.Add(id))
            {
                unique.Add(id);
            }
        }

        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);

        var activeTables = new List<(Guid Id, TableIdentifier Identifier, Table Table)>(unique.Count);
        for (var offset = 0; offset < unique.Count; offset += MaxIdentifiersPerChunk)
        {
            var count = Math.Min(MaxIdentifiersPerChunk, unique.Count - offset);
            await using var cmd = conn.CreateCommand();
            var sb = new StringBuilder(GovernanceRepository.CatalogSql.SelectTablesWherePrefix.Length + count * 96);
            sb.Append(GovernanceRepository.CatalogSql.SelectTablesWherePrefix);
            sb.Append("is_active = 1 AND (");
            AppendTableIdentifierTupleOrClause(cmd, sb, "source_name", unique, offset, count);
            sb.Append(')');
            cmd.CommandText = sb.ToString();

            var chunkTables = await repo.LoadActiveTablesAsync(cmd, ct).ConfigureAwait(false);
            foreach (var row in chunkTables)
            {
                if (seen.Contains(row.Identifier))
                {
                    activeTables.Add(row);
                }
            }
        }

        var result = await HydrateTablesAsync(repo, conn, activeTables, epochs: null, ct).ConfigureAwait(false);
        return await repo.ApplyDatasetCatalogOverlayAsync(result, ct).ConfigureAwait(false);
    }

    internal static async Task<List<TableMetadata>> LoadTablesByIdsAsync(
        IGovernanceDbSession repo,
        IReadOnlyList<Guid> tableIds,
        Dictionary<Guid, long>? epochs,
        CancellationToken ct)
    {
        if (tableIds.Count == 0)
        {
            return new List<TableMetadata>();
        }

        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        var activeTables = new List<(Guid Id, TableIdentifier Identifier, Table Table)>(tableIds.Count);
        for (var offset = 0; offset < tableIds.Count; offset += MaxIdentifiersPerChunk)
        {
            var count = Math.Min(MaxIdentifiersPerChunk, tableIds.Count - offset);
            var idStrings = new string[count];
            for (var i = 0; i < count; i++)
            {
                idStrings[i] = tableIds[offset + i].ToString();
            }

            await using var cmd = conn.CreateCommand();
            cmd.CommandText = GovernanceRepository.CatalogSql.SelectTablesWherePrefix
                + "is_active = 1 AND id IN ("
                + ConsentSqlCore.BindIdInClause(cmd, "tid", idStrings)
                + ")";

            var chunkTables = await repo.LoadActiveTablesAsync(cmd, ct).ConfigureAwait(false);
            activeTables.AddRange(chunkTables);
        }

        return await HydrateTablesAsync(repo, conn, activeTables, epochs, ct).ConfigureAwait(false);
    }

    internal static async Task<CatalogTablePage> QueryTablesAsync(
        IGovernanceDbSession repo,
        CatalogTableQuery query,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(query);
        query.EnsureValid(out var domain, out var schema, out var namePrefix, out var after);
        var limit = query.EffectiveLimit;

        await using var conn = await repo.OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();

        var sb = new StringBuilder(GovernanceRepository.CatalogSql.SelectTablesWherePrefix.Length + 512);
        sb.Append(GovernanceRepository.CatalogSql.SelectTablesWherePrefix);
        var hasWhere = false;

        void AppendAnd()
        {
            if (hasWhere)
            {
                sb.Append(" AND ");
            }

            hasWhere = true;
        }

        if (!query.IncludeInactive)
        {
            AppendAnd();
            sb.Append("is_active = 1");
        }

        if (domain is not null)
        {
            AppendAnd();
            sb.Append("LOWER(source_name) = LOWER(@dataSource)");
            cmd.AddBound("@dataSource", domain);
        }

        if (schema is not null)
        {
            AppendAnd();
            sb.Append("LOWER(schema_name) = LOWER(@schema)");
            cmd.AddBound("@schema", schema);
        }

        if (namePrefix is not null)
        {
            AppendAnd();
            sb.Append("LOWER(table_name) LIKE LOWER(@namePrefix) ESCAPE '\\'");
            cmd.AddBound("@namePrefix", EscapeLikePrefix(namePrefix) + "%");
        }

        if (after is { } afterId)
        {
            AppendAnd();
            sb.Append(
                "(LOWER(source_name) > LOWER(@afterDomain) "
                + "OR (LOWER(source_name) = LOWER(@afterDomain) AND LOWER(schema_name) > LOWER(@afterSchema)) "
                + "OR (LOWER(source_name) = LOWER(@afterDomain) AND LOWER(schema_name) = LOWER(@afterSchema) AND LOWER(table_name) > LOWER(@afterTable)))");
            cmd.AddBound("@afterDomain", afterId.Domain);
            cmd.AddBound("@afterSchema", afterId.Schema);
            cmd.AddBound("@afterTable", afterId.TableName);
        }

        if (!hasWhere)
        {
            sb.Append("1 = 1");
        }

        sb.Append(repo.Dialect.SelectSql(
            " ORDER BY LOWER(source_name), LOWER(schema_name), LOWER(table_name) LIMIT @take",
            " ORDER BY LOWER(source_name), LOWER(schema_name), LOWER(table_name) OFFSET 0 ROWS FETCH NEXT @take ROWS ONLY"));
        cmd.AddBound("@take", limit + 1, DbType.Int32);
        cmd.CommandText = sb.ToString();

        var rawKeys = new List<TableIdentifier?>();
        var fetched = await repo.LoadActiveTablesAsync(cmd, ct, rawKeys).ConfigureAwait(false);
        // More rows follow when the database returned more than a page, also if some of them were skipped as invalid.
        var hasMore = rawKeys.Count > limit;
        TableIdentifier? lastRawKey = null;
        for (var i = Math.Min(limit, rawKeys.Count) - 1; i >= 0 && lastRawKey is null; i--)
        {
            lastRawKey = rawKeys[i];
        }

        // The valid rows of the page are those up to the last raw key of the page (the rows are ordered by that key).
        var pageRows = hasMore && lastRawKey is { } boundary
            ? fetched.Where(r => CatalogTableCursor.Compare(r.Identifier, boundary) <= 0).ToList()
            : fetched;

        var items = await HydrateTablesAsync(repo, conn, pageRows, epochs: null, ct).ConfigureAwait(false);
        items = await CatalogMetadataBatchReader.ApplyOverlayAsync(repo, conn, items, ct).ConfigureAwait(false);

        var nextAfter = hasMore && lastRawKey is { } cursorKey
            ? CatalogTableCursor.Encode(cursorKey)
            : null;
        return new CatalogTablePage(items, nextAfter);
    }

    internal static string EscapeLikePrefix(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length + 4);
        foreach (var ch in value)
        {
            if (ch is '\\' or '%' or '_' or '[')
            {
                sb.Append('\\');
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static async Task<List<TableMetadata>> HydrateTablesAsync(
        IGovernanceDbSession repo,
        DbConnection conn,
        List<(Guid Id, TableIdentifier Identifier, Table Table)> activeTables,
        Dictionary<Guid, long>? epochs,
        CancellationToken ct)
    {
        if (activeTables.Count == 0)
        {
            return new List<TableMetadata>();
        }

        var columnsByTable = new Dictionary<Guid, List<TableColumn>>();
        var maskingRulesByTable = new Dictionary<Guid, Dictionary<string, MaskingRule>>();
        var corruptedTableIds = new HashSet<Guid>();
        var loadedIds = new List<Guid>(activeTables.Count);

        for (var offset = 0; offset < activeTables.Count; offset += MaxIdentifiersPerChunk)
        {
            var count = Math.Min(MaxIdentifiersPerChunk, activeTables.Count - offset);
            var idStrings = new string[count];
            for (var i = 0; i < count; i++)
            {
                var id = activeTables[offset + i].Id;
                loadedIds.Add(id);
                idStrings[i] = id.ToString();
            }

            await using var cmd = conn.CreateCommand();
            var prefix = repo.Dialect.SelectSql(
                GovernanceRepository.CatalogSql.SelectColumnsByTableIdsPrefixPg,
                GovernanceRepository.CatalogSql.SelectColumnsByTableIdsPrefixSs);
            cmd.CommandText = prefix + ConsentSqlCore.BindIdInClause(cmd, "tid", idStrings) + ") ORDER BY c.table_id, c.ordinal, c.column_name";

            var (chunkCols, chunkMasks, chunkCorrupt) = await repo.LoadBatchTableColumnsAsync(cmd, ct).ConfigureAwait(false);
            foreach (var kv in chunkCols)
            {
                columnsByTable[kv.Key] = kv.Value;
            }

            foreach (var kv in chunkMasks)
            {
                maskingRulesByTable[kv.Key] = kv.Value;
            }

            corruptedTableIds.UnionWith(chunkCorrupt);
        }

        return await repo.AssembleTableMetadataListAsync(
            conn,
            activeTables,
            columnsByTable,
            maskingRulesByTable,
            corruptedTableIds,
            epochs,
            tryGetCached: null,
            ct).ConfigureAwait(false);
    }

    internal static async Task StampDeferredChangeVersionsAsync(
        DbConnection conn,
        DbTransaction tx,
        IReadOnlyList<(TableIdentifier Table, long Seq)> tables,
        long changeVersion,
        CancellationToken ct)
    {
        if (tables.Count == 0)
        {
            return;
        }

        var now = UtcTimestamp.Now();
        for (var offset = 0; offset < tables.Count; offset += MaxIdentifiersPerChunk)
        {
            var count = Math.Min(MaxIdentifiersPerChunk, tables.Count - offset);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;

            var sb = new StringBuilder();
            sb.Append("UPDATE POLICY_EPOCHS SET change_version = @changeVersion, updated_at = @now WHERE ");
            cmd.AddBound("@changeVersion", changeVersion, DbType.Int64);
            cmd.AddBound("@now", now);

            for (var i = 0; i < count; i++)
            {
                if (i > 0)
                {
                    sb.Append(" OR ");
                }

                var dn = "@d" + i.ToString(CultureInfo.InvariantCulture);
                var sn = "@s" + i.ToString(CultureInfo.InvariantCulture);
                var tn = "@t" + i.ToString(CultureInfo.InvariantCulture);
                sb.Append("(LOWER(domain) = LOWER(").Append(dn)
                  .Append(") AND LOWER(schema_name) = LOWER(").Append(sn)
                  .Append(") AND LOWER(table_name) = LOWER(").Append(tn).Append("))");
                cmd.AddBound(dn, tables[offset + i].Table.Domain);
                cmd.AddBound(sn, tables[offset + i].Table.Schema);
                cmd.AddBound(tn, tables[offset + i].Table.TableName);
            }

            cmd.CommandText = sb.ToString();
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static void AppendTableIdentifierTupleOrClause(
        DbCommand cmd,
        StringBuilder sb,
        string sourceColumnName,
        IReadOnlyList<TableIdentifier> identifiers,
        int offset,
        int count)
    {
        for (var i = 0; i < count; i++)
        {
            if (i > 0)
            {
                sb.Append(" OR ");
            }

            var dn = "@d" + i.ToString(CultureInfo.InvariantCulture);
            var sn = "@s" + i.ToString(CultureInfo.InvariantCulture);
            var tn = "@t" + i.ToString(CultureInfo.InvariantCulture);
            sb.Append("(LOWER(").Append(sourceColumnName).Append(") = LOWER(").Append(dn)
              .Append(") AND LOWER(schema_name) = LOWER(").Append(sn)
              .Append(") AND LOWER(table_name) = LOWER(").Append(tn).Append("))");
            cmd.AddBound(dn, identifiers[offset + i].Domain);
            cmd.AddBound(sn, identifiers[offset + i].Schema);
            cmd.AddBound(tn, identifiers[offset + i].TableName);
        }
    }
}
