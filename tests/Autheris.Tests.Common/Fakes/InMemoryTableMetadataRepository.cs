using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Security;

namespace Autheris.Tests.Common.Fakes;

/// <summary>
/// Passive in-memory table catalog. Seed with <see cref="Add"/>; reads return only seeded active tables
/// (unknown or inactive identifiers resolve to null, like the SQL repository). The repository has no tenant concept
/// (callers apply tenant visibility), so none is simulated. Writes upsert by identifier; every other operation
/// without an interface default (settings, discovery artifacts, key definitions) throws.
/// </summary>
public sealed class InMemoryTableMetadataRepository : ITableMetadataRepository
{
    private readonly object _gate = new();
    private readonly Dictionary<TableIdentifier, TableMetadata> _tables = [];
    private readonly List<TableMetadata> _upserted = [];
    private readonly List<TableIdentifier> _getCalls = [];
    private readonly List<TableIdentifier> _keyReplacements = [];
    private int _upsertCalls;

    public int UpsertCalls => Volatile.Read(ref _upsertCalls);

    public IReadOnlyList<TableMetadata> UpsertedTables
    {
        get { lock (_gate) { return _upserted.ToArray(); } }
    }

    public IReadOnlyList<TableIdentifier> GetCalls
    {
        get { lock (_gate) { return _getCalls.ToArray(); } }
    }

    public IReadOnlyList<TableIdentifier> KeyReplacements
    {
        get { lock (_gate) { return _keyReplacements.ToArray(); } }
    }

    public Action<TableMetadata>? OnUpsert { get; set; }
    public bool SimulateEmptyBatchResult { get; set; }

    public InMemoryTableMetadataRepository(params TableMetadata[] seed)
    {
        foreach (var t in seed) { Add(t); }
    }

    public InMemoryTableMetadataRepository Add(TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        lock (_gate) { _tables[metadata.Identifier] = metadata; }
        return this;
    }

    public TableMetadata? Peek(TableIdentifier table)
    {
        lock (_gate) { return _tables.TryGetValue(table, out var m) ? m : null; }
    }

    public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
    {
        lock (_gate)
        {
            _getCalls.Add(table);
            return Task.FromResult(_tables.TryGetValue(table, out var m) && m.Table.IsActive ? m : null);
        }
    }

    public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Values.Where(m => m.Table.IsActive).ToList());
        }
    }

    public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        query.EnsureValid(out var domain, out var schema, out var namePrefix, out var after);
        var limit = query.EffectiveLimit;
        List<TableMetadata> snapshot;
        lock (_gate)
        {
            snapshot = [.. _tables.Values];
        }

        var matched = snapshot
            .Where(t => query.IncludeInactive || t.Table.IsActive)
            .Where(t => domain is null || string.Equals(t.Identifier.Domain, domain, StringComparison.OrdinalIgnoreCase))
            .Where(t => schema is null || string.Equals(t.Identifier.Schema, schema, StringComparison.OrdinalIgnoreCase))
            .Where(t => namePrefix is null || t.Identifier.TableName.StartsWith(namePrefix, StringComparison.OrdinalIgnoreCase))
            .Where(t => after is null || CatalogTableCursor.Compare(t.Identifier, after.Value) > 0)
            .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
            .Take(limit + 1)
            .ToList();

        var hasMore = matched.Count > limit;
        var items = hasMore ? matched.Take(limit).ToList() : matched;
        var nextAfter = hasMore ? CatalogTableCursor.Encode(items[^1].Identifier) : null;
        return Task.FromResult(new CatalogTablePage(items, nextAfter));
    }

    public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
    {
        OnUpsert?.Invoke(metadata);
        Interlocked.Increment(ref _upsertCalls);
        // Like the persistent repository, a write merges with the stored governance state; UpsertedTables holds the request as sent.
        TableMetadata stored;
        lock (_gate)
        {
            _tables.TryGetValue(metadata.Identifier, out var existing);
            stored = Autheris.Application.Catalog.Services.CatalogGovernanceRatchet.Merge(metadata, existing);
            _tables[metadata.Identifier] = stored;
            _upserted.Add(metadata);
        }

        return Task.FromResult(stored);
    }

    public async Task<IReadOnlyList<CatalogTableUpsertResult>> UpsertTableMetadataBatchAsync(
        IReadOnlyList<TableMetadata> batch,
        CancellationToken ct = default)
    {
        if (SimulateEmptyBatchResult)
        {
            return Array.Empty<CatalogTableUpsertResult>();
        }

        ArgumentNullException.ThrowIfNull(batch);
        if (batch.Count == 0)
        {
            return Array.Empty<CatalogTableUpsertResult>();
        }

        var results = new CatalogTableUpsertResult[batch.Count];
        for (var i = 0; i < batch.Count; i++)
        {
            var stored = await UpsertTableMetadataAsync(batch[i], ct).ConfigureAwait(false);
            results[i] = new CatalogTableUpsertResult(stored, CatalogUpsertKind.Updated, CatalogWriteClassification.Restrictive);
        }

        return results;
    }

    public Task<bool> DeleteTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
    {
        lock (_gate)
        {
            return Task.FromResult(_tables.Remove(table));
        }
    }

    public async Task ExecuteInTransactionAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        Dictionary<TableIdentifier, TableMetadata> snapshot;
        lock (_gate)
        {
            snapshot = new Dictionary<TableIdentifier, TableMetadata>(_tables);
        }

        try
        {
            await operation(ct).ConfigureAwait(false);
        }
        catch
        {
            lock (_gate)
            {
                _tables.Clear();
                foreach (var (k, v) in snapshot)
                {
                    _tables[k] = v;
                }
            }

            throw;
        }
    }

    public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
        TableIdentifier table,
        IReadOnlyList<string> primaryKey,
        IReadOnlyList<TableIndexDefinition> indexes,
        IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
        CancellationToken ct = default)
    {
        lock (_gate) { _keyReplacements.Add(table); }
        var empty = new TableKeyDefinition([], []);
        return Task.FromResult<TableKeyDefinitionChange?>(new TableKeyDefinitionChange(empty, new TableKeyDefinition(primaryKey, indexes, primaryKeyDirections)));
    }
}
