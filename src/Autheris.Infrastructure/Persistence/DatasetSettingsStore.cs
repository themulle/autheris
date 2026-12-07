using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using Autheris.Application.Catalog;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence.Catalog;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// SQL of the atomic dataset settings write: row lookup and lock, the consistent snapshot read and the fixed-order writes of state, required
/// filters, keys, discovery, privacy and tags. The caller owns the connection and the transaction (commit, version and epoch bump, invalidation).
/// </summary>
internal static class DatasetSettingsStore
{
    /// <summary>The <c>TABLES</c> row fields the settings need.</summary>
    internal sealed record TableRow(Guid Id, Table Table, string? RequiredFilterJson);

    /// <summary>Id of the table with this identifier (any state). With <paramref name="locked"/> the engine's row lock is taken.</summary>
    internal static async Task<Guid?> FindIdAsync(
        DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, TableIdentifier table, bool locked, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        CatalogKeyDefinitionStore.Enlist(cmd, tx);
        cmd.CommandText = locked
            ? dialect.TableLookupSql
            : $"SELECT id FROM {dialect.Prefix}TABLES WHERE LOWER(source_name) = LOWER(@domain) AND LOWER(schema_name) = LOWER(@schema) AND LOWER(table_name) = LOWER(@table)";
        CatalogKeyDefinitionStore.AddParameter(cmd, "@domain", table.Domain);
        CatalogKeyDefinitionStore.AddParameter(cmd, "@schema", table.Schema);
        CatalogKeyDefinitionStore.AddParameter(cmd, "@table", table.TableName);
        var id = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return id is not null && id is not DBNull && Guid.TryParse(Convert.ToString(id, CultureInfo.InvariantCulture), out var parsed) ? parsed : null;
    }

    internal static async Task<TableRow?> ReadRowAsync(
        DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, Guid tableId, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        CatalogKeyDefinitionStore.Enlist(cmd, tx);
        cmd.CommandText = $"SELECT source_type, source_name, schema_name, table_name, is_active, doc_source, source_meta_json, required_filter_columns_json FROM {dialect.Prefix}TABLES WHERE id = @tid";
        CatalogKeyDefinitionStore.AddParameter(cmd, "@tid", tableId.ToString());
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        IReadOnlyDictionary<string, string>? sourceMeta = null;
        if (!reader.IsDBNull(6))
        {
            var parsed = GovernanceRepository.ParseColumnMetaJson(reader.GetString(6));
            if (parsed.Count > 0)
            {
                sourceMeta = parsed;
            }
        }

        var table = new Table
        {
            Id = tableId,
            SourceType = reader.GetString(0),
            SourceName = reader.GetString(1),
            SchemaName = reader.GetString(2),
            TableName = reader.GetString(3),
            IsActive = Convert.ToInt32(reader.GetValue(4), CultureInfo.InvariantCulture) == 1,
            DocumentationSource = reader.IsDBNull(5) ? null : reader.GetString(5),
            SourceMeta = sourceMeta
        };
        return new TableRow(tableId, table, reader.IsDBNull(7) ? null : reader.GetString(7));
    }

    /// <summary>The settings of a row as one snapshot. An unreadable key or filter definition is flagged, never thrown and never read as empty silently.</summary>
    internal static async Task<DatasetSettingsSnapshot> ReadSnapshotAsync(
        DbConnection conn, DbTransaction? tx, KeyDefinitionDialect dialect, TableRow row, CancellationToken ct)
    {
        var identifier = new TableIdentifier(row.Table.SourceName, row.Table.SchemaName, row.Table.TableName);

        var keys = new TableKeyDefinition([], []);
        var keysUnavailable = false;
        try
        {
            var columns = await CatalogKeyDefinitionStore.ReadColumnsAsync(conn, tx, dialect, row.Id, ct).ConfigureAwait(false);
            var (pk, pkDirections, indexes) = await CatalogKeyDefinitionStore.ReadAsync(conn, tx, dialect, identifier, row.Id, columns, ct).ConfigureAwait(false);
            keys = new TableKeyDefinition(pk, indexes, KeyDirections.Canonical(pkDirections));
        }
        catch (TableMetadataUnavailableException)
        {
            keysUnavailable = true;
        }

        var filters = DatasetRequiredFilters.None;
        var filtersUnavailable = false;
        try
        {
            var (columns, groups) = RequiredFilterJson.Parse(row.RequiredFilterJson);
            filters = new DatasetRequiredFilters(columns, groups.Select(g => (IReadOnlyList<string>)g).ToList());
        }
        catch (RequiredFilterDefinitionException)
        {
            filtersUnavailable = true;
        }

        var catalog = await DatasetCatalogStore.ReadStrictAsync(conn, tx, dialect, row.Id, ct).ConfigureAwait(false);
        return new DatasetSettingsSnapshot(DatasetLifecycle.Resolve(row.Table), keys, filters, catalog, keysUnavailable, filtersUnavailable)
        {
            Target = new TableMetadata { Identifier = identifier, Table = row.Table }
        };
    }

    /// <summary>True when every requested column exists on the table (case-insensitive).</summary>
    internal static async Task<bool> ColumnsExistAsync(
        DbConnection conn, DbTransaction tx, KeyDefinitionDialect dialect, Guid tableId, IEnumerable<string> requested, CancellationToken ct)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var cmd = conn.CreateCommand())
        {
            CatalogKeyDefinitionStore.Enlist(cmd, tx);
            cmd.CommandText = $"SELECT column_name FROM {dialect.Prefix}TABLE_COLUMNS WHERE table_id = @tid";
            CatalogKeyDefinitionStore.AddParameter(cmd, "@tid", tableId.ToString());
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                names.Add(reader.GetString(0));
            }
        }

        return requested.All(names.Contains);
    }

    /// <summary>The writes in their fixed order: state, required filters, keys, discovery, privacy, tags. Any exception propagates to the caller's rollback.</summary>
    internal static async Task WriteAsync(
        DbConnection conn, DbTransaction tx, KeyDefinitionDialect dialect, TableRow row, DatasetSettingsWrite write, DatasetSettingsSnapshot before, CancellationToken ct)
    {
        var tableId = row.Id;
        var actor = write.Actor;

        if (write.State is { } state && !string.Equals(state, before.State, StringComparison.Ordinal))
        {
            var updated = DatasetLifecycle.Apply(row.Table, state);
            await CatalogKeyDefinitionStore.ExecAsync(conn, tx,
                $"UPDATE {dialect.Prefix}TABLES SET is_active = @a, source_meta_json = @m WHERE id = @tid", ct,
                ("@a", updated.IsActive ? 1 : 0),
                ("@m", (object?)CatalogTablePersistedProjection.SerializeSourceMeta(updated.SourceMeta) ?? DBNull.Value),
                ("@tid", tableId.ToString())).ConfigureAwait(false);
        }

        if (write.RequiredFilters is { } filters)
        {
            var json = RequiredFilterJson.Serialize(
                [.. filters.Columns],
                [.. filters.Groups.Select(g => ImmutableArray.CreateRange(g))]);
            await CatalogKeyDefinitionStore.ExecAsync(conn, tx,
                $"UPDATE {dialect.Prefix}TABLES SET required_filter_columns_json = @j WHERE id = @tid", ct,
                ("@j", (object?)json ?? DBNull.Value),
                ("@tid", tableId.ToString())).ConfigureAwait(false);
        }

        if (write.Keys is { } keys)
        {
            var replaced = await CatalogKeyDefinitionStore.ReplaceNarrowAsync(
                conn, tx, dialect, write.Table, keys.PrimaryKey, keys.Indexes, keys.PrimaryKeyDirections, () => Task.CompletedTask, ct).ConfigureAwait(false);
            if (replaced is null)
            {
                throw new InvalidOperationException("The dataset disappeared while it was locked.");
            }
        }

        if (write.DiscoveryHidden is not null || write.SamplesDisabled is not null || write.HiddenColumns is not null)
        {
            await DatasetCatalogStore.SetDiscoveryFlagsCoreAsync(
                conn, tx, dialect, tableId, before.Catalog, write.DiscoveryHidden, write.SamplesDisabled, write.HiddenColumns, actor, ct).ConfigureAwait(false);
        }

        if (write.MinGroupSizeSpecified || write.NonPersonalSpecified)
        {
            await DatasetCatalogStore.SetPrivacyCoreAsync(
                conn, tx, dialect, tableId, before.Catalog,
                write.MinGroupSizeSpecified ? write.MinGroupSize : before.Catalog.MinGroupSize,
                write.NonPersonalSpecified ? write.NonPersonal : before.Catalog.NonPersonal,
                actor, ct).ConfigureAwait(false);
        }

        if (write.ReplaceTags is { } replace)
        {
            var current = await DatasetCatalogStore.ReadStrictAsync(conn, tx, dialect, tableId, ct).ConfigureAwait(false);
            await DatasetCatalogStore.ReplaceTagsCoreAsync(
                conn, tx, dialect, tableId, current, DatasetCatalogStore.Normalize(replace), DatasetTagSource.Admin, actor, ct).ConfigureAwait(false);
        }

        if (write.AddTags is not null || write.RemoveTags is not null)
        {
            var current = await DatasetCatalogStore.ReadStrictAsync(conn, tx, dialect, tableId, ct).ConfigureAwait(false);
            await DatasetCatalogStore.ChangeTagsCoreAsync(
                conn, tx, dialect, tableId, current,
                DatasetCatalogStore.Normalize(write.AddTags ?? []), DatasetCatalogStore.Normalize(write.RemoveTags ?? []), actor, ct).ConfigureAwait(false);
        }
    }
}
