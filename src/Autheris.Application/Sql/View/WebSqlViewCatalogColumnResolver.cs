namespace Autheris.Application.Sql.View;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;

/// <summary>
/// Issue #1295: resolves active catalog column names for a single governed base table when a stored statement uses
/// <c>SELECT *</c> or <c>SELECT t.*</c> with a structured <c>view</c>. Returns <see langword="null"/> when the table
/// cannot be unambiguously resolved to an active catalog table (fail closed).
/// </summary>
public static class WebSqlViewCatalogColumnResolver
{
    public static async Task<IReadOnlyList<string>?> ResolveAsync(
        ITableMetadataRepository? metadataRepository,
        string? defaultDataSource,
        IReadOnlyList<string> tableNameParts,
        CancellationToken ct = default)
    {
        if (metadataRepository is null || tableNameParts is null || tableNameParts.Count == 0)
        {
            return null;
        }

        TableIdentifier? identifier = tableNameParts.Count switch
        {
            3 => new TableIdentifier(tableNameParts[0], tableNameParts[1], tableNameParts[2]),
            2 when !string.IsNullOrWhiteSpace(defaultDataSource) => new TableIdentifier(defaultDataSource.Trim(), tableNameParts[0], tableNameParts[1]),
            _ => null
        };

        if (identifier is null)
        {
            return null;
        }

        var metadata = await metadataRepository.GetTableMetadataAsync(identifier.Value, ct).ConfigureAwait(false);
        if (metadata is null || !metadata.Table.IsActive || metadata.Columns.Count == 0)
        {
            return null;
        }

        return metadata.Columns
            .Where(static c => !string.IsNullOrWhiteSpace(c.ColumnName))
            .Select(static c => c.ColumnName)
            .ToList();
    }

    /// <summary>
    /// Issue #1294: resolves the declared primary key columns of a single active catalog base table so paged views can append
    /// deterministic tie-break columns and continue beyond <c>Paging:MaxOffset</c> via keyset paging.
    /// </summary>
    public static async Task<IReadOnlyList<string>?> ResolvePrimaryKeyAsync(
        ITableMetadataRepository? metadataRepository,
        string? defaultDataSource,
        IReadOnlyList<string> tableNameParts,
        CancellationToken ct = default)
    {
        if (metadataRepository is null || tableNameParts is null || tableNameParts.Count == 0)
        {
            return null;
        }

        TableIdentifier? identifier = tableNameParts.Count switch
        {
            3 => new TableIdentifier(tableNameParts[0], tableNameParts[1], tableNameParts[2]),
            2 when !string.IsNullOrWhiteSpace(defaultDataSource) => new TableIdentifier(defaultDataSource.Trim(), tableNameParts[0], tableNameParts[1]),
            _ => null
        };

        if (identifier is null)
        {
            return null;
        }

        var metadata = await metadataRepository.GetTableMetadataAsync(identifier.Value, ct).ConfigureAwait(false);
        if (metadata is null || !metadata.Table.IsActive)
        {
            return null;
        }

        return Services.GovernedSqlRewriter.TryResolveDefaultKeysetKeyColumns(metadata);
    }
}
