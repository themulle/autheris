namespace Autheris.Application.State.Caching.TableCache;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Common;

/// <summary>
/// Thread-safe in-memory table cache catalog backed by immutable FrozenDictionary snapshots.
/// Provides zero-allocation, lock-free O(1) reads for query routing and inspection.
/// Conforms to 01.
/// </summary>
public sealed class TableCacheCatalog : ITableCacheCatalog
{
    private readonly object _syncLock = new();
    private readonly Dictionary<TableIdentifier, TableCacheEntryMetadata> _entries = new();
    private volatile FrozenDictionary<TableIdentifier, TableCacheEntryMetadata> _snapshot =
        FrozenDictionary<TableIdentifier, TableCacheEntryMetadata>.Empty;

    public bool TryGet(TableIdentifier table, out TableCacheEntryMetadata? metadata)
    {
        return _snapshot.TryGetValue(table, out metadata);
    }

    public void Upsert(TableCacheEntryMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        lock (_syncLock)
        {
            _entries[metadata.Table] = metadata;
            _snapshot = _entries.ToFrozenDictionary();
        }
    }

    public bool TryReplace(TableCacheEntryMetadata seen, TableCacheEntryMetadata next)
    {
        ArgumentNullException.ThrowIfNull(seen);
        ArgumentNullException.ThrowIfNull(next);
        lock (_syncLock)
        {
            if (!_entries.TryGetValue(seen.Table, out var current) || !ReferenceEquals(current, seen))
            {
                return false;
            }

            Upsert(next);
            return true;
        }
    }

    public bool Remove(TableIdentifier table)
    {
        lock (_syncLock)
        {
            if (_entries.Remove(table))
            {
                _snapshot = _entries.ToFrozenDictionary();
                return true;
            }

            return false;
        }
    }

    public bool RemoveGeneration(TableCacheEntryMetadata seen)
    {
        ArgumentNullException.ThrowIfNull(seen);
        lock (_syncLock)
        {
            return _entries.TryGetValue(seen.Table, out var current) && current.GenerationEpoch == seen.GenerationEpoch && Remove(seen.Table);
        }
    }

    public IReadOnlyList<TableCacheEntryMetadata> GetAll()
    {
        return _snapshot.Values as IReadOnlyList<TableCacheEntryMetadata> ?? [.. _snapshot.Values];
    }

    public FrozenDictionary<TableIdentifier, TableCacheEntryMetadata> GetSnapshot()
    {
        return _snapshot;
    }
}
