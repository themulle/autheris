using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Classification;

/// <summary>A resolved column together with its table; <see cref="Canonical"/> is the only form that leaves the service.</summary>
public sealed record ColumnAddress(TableMetadata Meta, TableColumn Column)
{
    public string Canonical => Autheris.Domain.Common.ColumnId.Format(Meta.Identifier, Column.ColumnName);
}

/// <summary>
/// Translates a parsed <c>domain.schema.table.column</c> address into the stored column. It applies no tenant or visibility filter:
/// the caller authorizes on <see cref="ColumnAddress.Meta"/> and answers every denial like an unknown column.
/// </summary>
public static class ColumnIdResolver
{
    /// <summary>
    /// Exact (ordinal) column-name match first, then a case-insensitive match. Several case-insensitive matches without an exact one
    /// resolve to <c>null</c>: the address is never guessed.
    /// </summary>
    public static async Task<ColumnAddress?> ResolveAsync(
        TableIdentifier table, string column, ITableMetadataRepository tables, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tables);
        var meta = await tables.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (meta is null)
        {
            return null;
        }

        TableColumn? insensitive = null;
        var ambiguous = false;
        foreach (var candidate in meta.Columns)
        {
            if (string.Equals(candidate.ColumnName, column, StringComparison.Ordinal))
            {
                return new ColumnAddress(meta, candidate);
            }

            if (string.Equals(candidate.ColumnName, column, StringComparison.OrdinalIgnoreCase))
            {
                ambiguous = insensitive is not null;
                insensitive ??= candidate;
            }
        }

        return insensitive is null || ambiguous ? null : new ColumnAddress(meta, insensitive);
    }
}
