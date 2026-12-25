namespace Autheris.Domain.Caching.TableCache;

using System.Collections.Frozen;
using System.Collections.Generic;
using Autheris.Domain.Common;

/// <summary>
/// Fast thread-safe catalog for registered cached tables with FrozenDictionary snapshots.
/// </summary>
public interface ITableCacheCatalog
{
    bool TryGet(TableIdentifier table, out TableCacheEntryMetadata? metadata);

    void Upsert(TableCacheEntryMetadata metadata);

    /// <summary>Replaces <paramref name="seen"/> only while it still is the entry of its table.</summary>
    bool TryReplace(TableCacheEntryMetadata seen, TableCacheEntryMetadata next);

    bool Remove(TableIdentifier table);

    /// <summary>Removes the entry of <paramref name="seen"/> only while it still is that generation.</summary>
    bool RemoveGeneration(TableCacheEntryMetadata seen);

    IReadOnlyList<TableCacheEntryMetadata> GetAll();

    FrozenDictionary<TableIdentifier, TableCacheEntryMetadata> GetSnapshot();
}
