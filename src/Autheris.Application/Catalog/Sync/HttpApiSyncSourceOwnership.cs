namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// A source name belongs to the repository that first declared it, because the source's secret namespace is derived from the name. A commit
/// of another repository may not declare tables under that source other than the ones the owner already has (those are reported as drift).
/// </summary>
internal static class HttpApiSyncSourceOwnership
{
    internal static void Validate(
        IReadOnlyDictionary<string, (ParsedHttpApiEntry Entry, int ExtractedCount)> entries,
        IReadOnlyList<(string SourceName, TableMetadata Metadata)> desired,
        IEnumerable<TableMetadata> existing,
        string? normalizedRepo)
    {
        var existingList = existing as IReadOnlyCollection<TableMetadata> ?? existing.ToList();
        foreach (var (sourceName, (entry, _)) in entries)
        {
            var foreignIds = new HashSet<TableIdentifier>();
            foreach (var table in existingList)
            {
                var existingSource = HttpApiSyncService.TryGetMetaValue(table, HttpApiSyncService.ApiSourceMetaKey);
                if (HttpApiSyncService.IsGitManaged(table) &&
                    existingSource is not null &&
                    string.Equals(existingSource, sourceName, StringComparison.OrdinalIgnoreCase) &&
                    HttpApiSyncService.IsOwnedByDifferentRepository(table, normalizedRepo))
                {
                    foreignIds.Add(table.Identifier);
                }
            }

            if (foreignIds.Count > 0 &&
                desired.Any(d => string.Equals(d.SourceName, sourceName, StringComparison.OrdinalIgnoreCase) && !foreignIds.Contains(d.Metadata.Identifier)))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.RepositoryMismatch,
                    entry.MetadataFileIndex,
                    $"Source '{sourceName}' belongs to a different repository.");
            }
        }
    }

    /// <summary>The store keeps a table that still has grants or protections: a table created by a failed commit must not stay active.</summary>
    internal static async System.Threading.Tasks.Task DeactivateKeptTableAsync(
        Autheris.Application.Common.Interfaces.ITableMetadataRepository repository, TableMetadata table, System.Threading.CancellationToken ct)
    {
        var meta = table.Table.SourceMeta is not null
            ? new Dictionary<string, string>(table.Table.SourceMeta, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        meta[HttpApiSyncService.DeactivatedByMetaKey] = HttpApiSyncService.DeactivatedBySyncValue;
        try
        {
            await repository.UpsertTableMetadataAsync(
                table with { Table = table.Table with { IsActive = false, SourceMeta = meta }, WriteIntent = HttpApiSyncService.GitSyncIntent }, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Reported through the failed count of the compensation either way.
        }
    }
}
