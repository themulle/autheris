namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public sealed partial class CatalogSearchEngine
{
    /// <summary>
    /// Issue #1901: the display names of the active owners per table, in one batch (never e-mail addresses or SIDs). A failed lookup
    /// indexes the tables without owners; it never fails the index build.
    /// </summary>
    private async Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<string>>> LoadOwnerDisplayNamesAsync(
        IReadOnlyList<TableMetadata> tables,
        CancellationToken ct)
    {
        if (_ownership is null || tables.Count == 0)
        {
            return ImmutableDictionary<TableIdentifier, IReadOnlyList<string>>.Empty;
        }

        try
        {
            var owners = await _ownership.GetDataOwnersForTableMetadataAsync(tables, ct).ConfigureAwait(false);
            var result = new Dictionary<TableIdentifier, IReadOnlyList<string>>(owners.Count);
            foreach (var (id, entries) in owners)
            {
                List<string>? names = null;
                foreach (var entry in entries)
                {
                    if (entry.IsActive && !string.IsNullOrWhiteSpace(entry.DisplayName))
                    {
                        (names ??= []).Add(entry.DisplayName);
                    }
                }

                if (names is not null)
                {
                    result[id] = names;
                }
            }

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Catalog search: owner lookup failed; tables are indexed without owner names.");
            return ImmutableDictionary<TableIdentifier, IReadOnlyList<string>>.Empty;
        }
    }
}
