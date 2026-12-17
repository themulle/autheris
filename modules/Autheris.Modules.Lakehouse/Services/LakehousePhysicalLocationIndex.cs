namespace Autheris.Extensions.Lakehouse.Services;

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Thread-safe, version-aware index of active catalog table physical locations for O(path-depth)
/// exclusivity verification in Iceberg REST <c>LoadTable</c>. Automatically updates via delta queries
/// or rebuilds when the catalog version advances, avoiding full-catalog scans per request and
/// supporting arbitrarily large catalogs without pagination denials.
/// </summary>
public sealed class LakehousePhysicalLocationIndex : IDisposable
{
    private readonly ConditionalWeakTable<ITableMetadataRepository, RepositoryLocationState> _states = new();
    private readonly List<WeakReference<RepositoryLocationState>> _trackedStates = [];
    private readonly object _trackGate = new();
    private readonly IDisposable? _eventSubscription;
    private bool _disposed;

    public LakehousePhysicalLocationIndex(IEventBus? eventBus = null)
    {
        if (eventBus is not null)
        {
            _eventSubscription = eventBus.Subscribe<object>(
                ICatalogVersionProvider.CatalogChangedEventChannel,
                _ =>
                {
                    InvalidateAll();
                    return Task.CompletedTask;
                });
        }
    }

    public async ValueTask<bool> HasOverlappingLocationAsync(
        ITableMetadataRepository repo,
        TableMetadata currentTable,
        string tableLocation,
        string? loadedLocation,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(repo);
        ArgumentNullException.ThrowIfNull(currentTable);

        var normTable = IcebergRestCatalogFederationService.NormalizeTableLocation(tableLocation);
        var normLoaded = string.IsNullOrWhiteSpace(loadedLocation)
            ? string.Empty
            : IcebergRestCatalogFederationService.NormalizeTableLocation(loadedLocation);

        if (normTable.Length == 0 && normLoaded.Length == 0)
        {
            return false;
        }

        var state = GetOrCreateState(repo);
        var currentVersion = await repo.GetCatalogVersionAsync(ct).ConfigureAwait(false);
        return await state.HasOverlapAsync(repo, currentVersion, currentTable.Identifier, normTable, normLoaded, ct).ConfigureAwait(false);
    }

    public void Invalidate(ITableMetadataRepository repo)
    {
        ArgumentNullException.ThrowIfNull(repo);
        if (_states.TryGetValue(repo, out var state))
        {
            state.MarkDirty();
        }
    }

    public void InvalidateAll()
    {
        lock (_trackGate)
        {
            for (var i = _trackedStates.Count - 1; i >= 0; i--)
            {
                if (_trackedStates[i].TryGetTarget(out var target))
                {
                    target.MarkDirty();
                }
                else
                {
                    _trackedStates.RemoveAt(i);
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _eventSubscription?.Dispose();
        lock (_trackGate)
        {
            foreach (var weakState in _trackedStates)
            {
                if (weakState.TryGetTarget(out var state))
                {
                    state.Dispose();
                }
            }

            _trackedStates.Clear();
        }
    }

    private RepositoryLocationState GetOrCreateState(ITableMetadataRepository repo)
    {
        return _states.GetValue(repo, r =>
        {
            var created = new RepositoryLocationState();
            lock (_trackGate)
            {
                for (var i = _trackedStates.Count - 1; i >= 0; i--)
                {
                    if (!_trackedStates[i].TryGetTarget(out _))
                    {
                        _trackedStates.RemoveAt(i);
                    }
                }

                _trackedStates.Add(new WeakReference<RepositoryLocationState>(created));
            }

            return created;
        });
    }

    private sealed class RepositoryLocationState : IDisposable
    {
        private readonly SemaphoreSlim _gate = new(1, 1);
        private readonly Dictionary<TableIdentifier, string> _locationByTable = new();
        private readonly Dictionary<string, HashSet<TableIdentifier>> _tablesByExactLocation = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<TableIdentifier>> _descendantsByPrefix = new(StringComparer.OrdinalIgnoreCase);
        private volatile bool _dirty;
        private bool _initialized;
        private CatalogVersion _lastVersion;
        private long _lastCombinedVersion;

        public void Dispose() => _gate.Dispose();

        public void MarkDirty() => _dirty = true;

        public async ValueTask<bool> HasOverlapAsync(
            ITableMetadataRepository repo,
            CatalogVersion currentVersion,
            TableIdentifier currentId,
            string normTable,
            string normLoaded,
            CancellationToken ct)
        {
            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                try
                {
                    if (!_initialized || _dirty)
                    {
                        await RebuildAsync(repo, currentVersion, ct).ConfigureAwait(false);
                    }
                    else if (_lastVersion != currentVersion)
                    {
                        await RefreshOnVersionChangeAsync(repo, currentVersion, ct).ConfigureAwait(false);
                    }
                }
                catch
                {
                    // A failed rebuild or delta may have left the maps partial; never trust them on the next call (fail-closed).
                    _initialized = false;
                    _dirty = true;
                    throw;
                }

                return (normTable.Length > 0 && HasOverlapLocked(currentId, normTable)) ||
                       (normLoaded.Length > 0 && HasOverlapLocked(currentId, normLoaded));
            }
            finally
            {
                _gate.Release();
            }
        }

        private async Task RefreshOnVersionChangeAsync(
            ITableMetadataRepository repo,
            CatalogVersion currentVersion,
            CancellationToken ct)
        {
            var combined = currentVersion.StructureVersion + currentVersion.ContentVersion;
            if (combined > _lastCombinedVersion)
            {
                try
                {
                    // Null: the repository keeps no change feed, so rebuild in full.
                    var changed = await repo.GetTablesChangedSinceAsync(_lastCombinedVersion, ct).ConfigureAwait(false);
                    if (changed is not null &&
                        !(changed.Count == 0 && currentVersion.StructureVersion > _lastVersion.StructureVersion) &&
                        changed.Count * 5 < Math.Max(1, _locationByTable.Count))
                    {
                        var updated = changed.Count > 0
                            ? await repo.GetTablesAsync(changed, ct).ConfigureAwait(false)
                            : Array.Empty<TableMetadata>();

                        foreach (var changedId in changed)
                        {
                            RemoveTableLocked(changedId);
                        }

                        foreach (var tableMeta in updated)
                        {
                            UpsertTableLocked(tableMeta);
                        }

                        _lastVersion = currentVersion;
                        _lastCombinedVersion = combined;
                        _dirty = false;
                        return;
                    }
                }
                catch (NotSupportedException)
                {
                    // Fallback to full paged rebuild for repositories without delta queries.
                }
            }

            await RebuildAsync(repo, currentVersion, ct).ConfigureAwait(false);
        }

        private async Task RebuildAsync(
            ITableMetadataRepository repo,
            CatalogVersion currentVersion,
            CancellationToken ct)
        {
            _locationByTable.Clear();
            _tablesByExactLocation.Clear();
            _descendantsByPrefix.Clear();

            string? after = null;
            while (true)
            {
                var page = await repo.QueryTablesAsync(
                    new CatalogTableQuery(
                        After: after,
                        Limit: CatalogTableQuery.MaxLimit),
                    ct).ConfigureAwait(false);

                if (page?.Items is { Count: > 0 } items)
                {
                    foreach (var candidate in items)
                    {
                        if (candidate is not null)
                        {
                            UpsertTableLocked(candidate);
                        }
                    }
                }

                if (page is null ||
                    !page.HasMore ||
                    string.IsNullOrEmpty(page.NextAfter) ||
                    string.Equals(after, page.NextAfter, StringComparison.Ordinal))
                {
                    break;
                }

                after = page.NextAfter;
            }

            _lastVersion = currentVersion;
            _lastCombinedVersion = currentVersion.StructureVersion + currentVersion.ContentVersion;
            _dirty = false;
            _initialized = true;
        }

        private void UpsertTableLocked(TableMetadata tableMeta)
        {
            RemoveTableLocked(tableMeta.Identifier);
            if (!tableMeta.Table.IsActive || string.IsNullOrWhiteSpace(tableMeta.Table.Location))
            {
                return;
            }

            var norm = IcebergRestCatalogFederationService.NormalizeTableLocation(tableMeta.Table.Location);
            if (norm.Length == 0)
            {
                return;
            }

            _locationByTable[tableMeta.Identifier] = norm;
            AddToBucket(_tablesByExactLocation, norm, tableMeta.Identifier);

            for (var i = 0; i < norm.Length; i++)
            {
                if (norm[i] == '/' && i > 0)
                {
                    AddToBucket(_descendantsByPrefix, norm[..i], tableMeta.Identifier);
                }
            }
        }

        private void RemoveTableLocked(TableIdentifier tableId)
        {
            if (!_locationByTable.Remove(tableId, out var prevNorm))
            {
                return;
            }

            RemoveFromBucket(_tablesByExactLocation, prevNorm, tableId);
            for (var i = 0; i < prevNorm.Length; i++)
            {
                if (prevNorm[i] == '/' && i > 0)
                {
                    RemoveFromBucket(_descendantsByPrefix, prevNorm[..i], tableId);
                }
            }
        }

        private bool HasOverlapLocked(TableIdentifier currentId, string normLoc)
        {
            if (ContainsOther(_tablesByExactLocation, normLoc, currentId) ||
                ContainsOther(_descendantsByPrefix, normLoc, currentId))
            {
                return true;
            }

            for (var i = 0; i < normLoc.Length; i++)
            {
                if (normLoc[i] == '/' && i > 0 && ContainsOther(_tablesByExactLocation, normLoc[..i], currentId))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool ContainsOther(Dictionary<string, HashSet<TableIdentifier>> map, string key, TableIdentifier currentId)
        {
            if (!map.TryGetValue(key, out var ids))
            {
                return false;
            }

            foreach (var id in ids)
            {
                if (!id.Equals(currentId))
                {
                    return true;
                }
            }

            return false;
        }

        private static void AddToBucket(Dictionary<string, HashSet<TableIdentifier>> map, string key, TableIdentifier id)
        {
            if (!map.TryGetValue(key, out var set))
            {
                set = new HashSet<TableIdentifier>();
                map[key] = set;
            }

            set.Add(id);
        }

        private static void RemoveFromBucket(Dictionary<string, HashSet<TableIdentifier>> map, string key, TableIdentifier id)
        {
            if (!map.TryGetValue(key, out var set))
            {
                return;
            }

            set.Remove(id);
            if (set.Count == 0)
            {
                map.Remove(key);
            }
        }
    }
}
