using System.Collections.Concurrent;
using System.Text.Json;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;

namespace Autheris.Infrastructure.Idempotency;

public sealed class InMemoryIdempotencyStore : IIdempotencyStore
{
    /// <summary>Default upper bound of live entries; new reservations above it are refused.</summary>
    public const int DefaultMaxEntries = 100_000;

    private sealed record Entry(string Json, DateTimeOffset ExpiresAt);

    private readonly int _maxEntries;

    private readonly ConcurrentDictionary<string, Entry> _store = new(StringComparer.OrdinalIgnoreCase);
    private readonly JsonSerializerOptions _jsonOptions = new(JsonSerializerDefaults.Web);

    public InMemoryIdempotencyStore(int maxEntries = DefaultMaxEntries)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        _maxEntries = maxEntries;
    }

    public Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class
    {
        if (_store.TryGetValue(key, out var entry))
        {
            if (entry.ExpiresAt > DateTimeOffset.UtcNow)
            {
                var val = JsonSerializer.Deserialize<T>(entry.Json, _jsonOptions);
                return Task.FromResult(val);
            }
            _store.TryRemove(key, out _);
        }
        return Task.FromResult<T?>(null);
    }

    public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
    {
        EnsureCapacityForNewKey(key);
        var entry = CreateEntry(value, ttl);
        var added = _store.TryAdd(key, entry);
        return Task.FromResult(added);
    }

    public Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
    {
        _store[key] = CreateEntry(value, ttl);
        return Task.CompletedTask;
    }

    public Task RemoveAsync(string key, CancellationToken ct = default)
    {
        _store.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    // Expired entries are evicted first; a live entry is never evicted, so a full store refuses the new reservation instead.
    private void EnsureCapacityForNewKey(string key)
    {
        if (_store.Count < _maxEntries || _store.ContainsKey(key))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        foreach (var kvp in _store)
        {
            if (kvp.Value.ExpiresAt <= now)
            {
                _store.TryRemove(kvp.Key, out _);
            }
        }

        if (_store.Count >= _maxEntries)
        {
            throw new IdempotencyStoreCapacityException();
        }
    }

    private Entry CreateEntry<T>(T value, TimeSpan ttl)
    {
        var now = DateTimeOffset.UtcNow;
        // Cleanup if size gets large
        if (_store.Count > 10000)
        {
            foreach (var kvp in _store)
            {
                if (kvp.Value.ExpiresAt <= now)
                {
                    _store.TryRemove(kvp.Key, out _);
                }
            }
        }

        var json = JsonSerializer.Serialize(value, _jsonOptions);
        return new Entry(json, now.Add(ttl));
    }
}
