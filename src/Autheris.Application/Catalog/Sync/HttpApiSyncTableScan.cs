namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>The catalog tables a commit is compared with.</summary>
internal static class HttpApiSyncTableScan
{
    private const int PageSize = 500;
    private const int MaxPagesPerDomain = 20;

    /// <summary>
    /// The tables of the named domains, inactive ones included so that one can become active again, and the active tables of the repository in
    /// every other domain: a source can move to another domain, and its tables in the former one belong to this commit as well.
    /// </summary>
    public static async Task<Dictionary<TableIdentifier, TableMetadata>> ReadAsync(
        ITableMetadataRepository repository, IEnumerable<string> domains, string? gitRepository, CancellationToken ct)
    {
        var tables = new Dictionary<TableIdentifier, TableMetadata>();
        foreach (var domain in domains)
        {
            await AddAsync(new CatalogTableQuery(DataSource: domain, IncludeInactive: true, Limit: PageSize), MaxPagesPerDomain, static _ => true).ConfigureAwait(false);
        }

        if (gitRepository is not null)
        {
            // One page of the catalog at a time; only the tables of the repository are held.
            await AddAsync(new CatalogTableQuery(Limit: PageSize), int.MaxValue, t =>
                HttpApiSyncService.IsGitManaged(t) && t.Table.SourceMeta?.GetValueOrDefault(HttpApiSyncService.GitRepositoryMetaKey) is { } owner
                && string.Equals(owner, gitRepository, StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
        }

        return tables;

        async Task AddAsync(CatalogTableQuery query, int maxPages, Func<TableMetadata, bool> belongs)
        {
            for (var page = 0; page < maxPages; page++)
            {
                var batch = await repository.QueryTablesAsync(query, ct).ConfigureAwait(false);
                foreach (var table in batch.Items.Where(belongs))
                {
                    tables[table.Identifier] = table;
                }

                if (string.IsNullOrEmpty(batch.NextAfter))
                {
                    return;
                }

                query = query with { After = batch.NextAfter };
            }

            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyTables);
        }
    }
}
