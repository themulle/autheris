namespace Autheris.Application.State;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging.Abstractions;

/// <summary>
/// K-K14: In-Memory reference implementation of IDistributedClusterStateProvider.
/// Used for single-node deployments, dev environments, and integration tests.
/// </summary>
public class InMemoryClusterStateProvider : IDistributedClusterStateProvider
{
    private sealed record Entry(string Serialized, DateTimeOffset ExpiresAt);

    private readonly ConcurrentDictionary<string, Entry> _store = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<Guid, Delegate>> _subscriptions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);
    private readonly object _kvLock = new();
    private readonly object _budgetLock = new();
    private readonly object _leaseLock = new();
    private readonly object _slotLock = new();
    private readonly Dictionary<string, Dictionary<string, DateTimeOffset>> _slots = new(StringComparer.Ordinal);
    private readonly Dictionary<string, LeaseEntry> _leases = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _fences = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private long _nextSweepAtTicks;

    /// <summary>
    /// Minimum time between two sweeps of expired keys. A key that is never read again is otherwise only removed by its own read,
    /// so the store would grow with every written key (#2011 H-2).
    /// </summary>
    internal static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(1);

    public InMemoryClusterStateProvider(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
        _nextSweepAtTicks = _time.GetUtcNow().Add(SweepInterval).UtcTicks;
    }

    /// <summary>The number of stored keys, expired ones included until they are swept or read.</summary>
    internal int EntryCount => _store.Count;

    /// <summary>
    /// Removes expired keys at most once per <see cref="SweepInterval"/>, piggybacked on writes. Only one caller wins the interval;
    /// removal compares the entry, so a key rewritten concurrently is kept.
    /// </summary>
    private void SweepExpiredIfDue(DateTimeOffset now)
    {
        var due = Volatile.Read(ref _nextSweepAtTicks);
        if (now.UtcTicks < due ||
            Interlocked.CompareExchange(ref _nextSweepAtTicks, now.Add(SweepInterval).UtcTicks, due) != due)
        {
            return;
        }

        foreach (var pair in _store)
        {
            if (pair.Value.ExpiresAt <= now)
            {
                _store.TryRemove(pair);
            }
        }
    }

    private sealed record LeaseEntry(Guid Owner, long Token, DateTimeOffset ExpiresAt);

    public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        lock (_kvLock)
        {
            if (_store.TryGetValue(key, out var entry))
            {
                if (entry.ExpiresAt > _time.GetUtcNow())
                {
                    var val = JsonSerializer.Deserialize<T>(entry.Serialized);
                    return ValueTask.FromResult(val);
                }

                _store.TryRemove(key, out _);
            }
        }

        return ValueTask.FromResult<T?>(default);
    }

    public ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);

        var now = _time.GetUtcNow();
        SweepExpiredIfDue(now);
        var expiresAt = (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue) ? DateTimeOffset.MaxValue : now.Add(ttl);
        var serialized = JsonSerializer.Serialize(value);
        lock (_kvLock)
        {
            _store[key] = new Entry(serialized, expiresAt);
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);

        var now = _time.GetUtcNow();
        SweepExpiredIfDue(now);
        var expiresAt = (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue) ? DateTimeOffset.MaxValue : now.Add(ttl);
        var serialized = JsonSerializer.Serialize(value);
        lock (_kvLock)
        {
            if (_store.TryGetValue(key, out var existing) && existing.ExpiresAt > now)
            {
                return ValueTask.FromResult(false);
            }

            _store[key] = new Entry(serialized, expiresAt);
            return ValueTask.FromResult(true);
        }
    }

    public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        lock (_kvLock)
        {
            return ValueTask.FromResult(_store.TryRemove(key, out _));
        }
    }

    public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        SweepExpiredIfDue(_time.GetUtcNow());

        // All numeric operations share _budgetLock so a concurrent increment and budget consume cannot lose updates.
        lock (_budgetLock)
        {
            var now = _time.GetUtcNow();
            var newExpiry = (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue) ? DateTimeOffset.MaxValue : now.Add(ttl);
            long result;
            DateTimeOffset expiresAt;
            if (_store.TryGetValue(key, out var existing) &&
                existing.ExpiresAt > now &&
                long.TryParse(existing.Serialized, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var current))
            {
                result = current + delta;
                expiresAt = existing.ExpiresAt;
            }
            else
            {
                result = delta;
                expiresAt = newExpiry;
            }

            _store[key] = new Entry(result.ToString(System.Globalization.CultureInfo.InvariantCulture), expiresAt);
            return ValueTask.FromResult<long?>(result);
        }
    }

    public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(
        string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        SweepExpiredIfDue(_time.GetUtcNow());

        lock (_budgetLock)
        {
            var now = _time.GetUtcNow();
            long current = 0;
            DateTimeOffset expiresAt = (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue) ? DateTimeOffset.MaxValue : now.Add(ttl);

            if (_store.TryGetValue(key, out var existing))
            {
                if (existing.ExpiresAt > now)
                {
                    if (long.TryParse(existing.Serialized, System.Globalization.CultureInfo.InvariantCulture, out var parsed))
                    {
                        current = parsed;
                    }
                    expiresAt = existing.ExpiresAt;
                }
            }

            if (current + cost <= limit)
            {
                var newTotal = current + cost;
                _store[key] = new Entry(newTotal.ToString(System.Globalization.CultureInfo.InvariantCulture), expiresAt);
                return ValueTask.FromResult((BudgetConsumeOutcome.Consumed, newTotal));
            }
            else
            {
                return ValueTask.FromResult((BudgetConsumeOutcome.Exhausted, current));
            }
        }
    }

    public async ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);

        if (_subscriptions.TryGetValue(channel, out var handlers))
        {
            foreach (var del in handlers.Values)
            {
                if (del is Func<T, ValueTask> handler)
                {
                    try
                    {
                        await handler(payload).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                        // A failing subscriber must not prevent delivery to the other subscribers or fail the publisher.
                    }
                }
            }
        }
    }

    public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        ArgumentNullException.ThrowIfNull(handler);

        var id = Guid.NewGuid();
        var handlers = _subscriptions.GetOrAdd(channel, static _ => new ConcurrentDictionary<Guid, Delegate>());
        handlers[id] = handler;

        return new SubscriptionLease(() =>
        {
            handlers.TryRemove(id, out _);
            return ValueTask.CompletedTask;
        });
    }

    public async ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);

        var sem = _locks.GetOrAdd(resourceKey, _ => new SemaphoreSlim(1, 1));
        var entered = await sem.WaitAsync(0, ct).ConfigureAwait(false);
        if (!entered)
        {
            return null;
        }

        return new LockLease(sem);
    }

    public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ttl, TimeSpan.Zero);

        var owner = Guid.NewGuid();
        long token;
        lock (_leaseLock)
        {
            var now = _time.GetUtcNow();
            if (_leases.TryGetValue(resourceKey, out var held) && held.ExpiresAt > now)
            {
                return ValueTask.FromResult<IDistributedLease?>(null);
            }

            // Seeded from the wall clock so tokens stay above those of a previous process generation (durable stores remember them).
            token = _fences.TryGetValue(resourceKey, out var last) ? last + 1 : _time.GetUtcNow().ToUnixTimeMilliseconds() * 1000;
            _fences[resourceKey] = token;
            _leases[resourceKey] = new LeaseEntry(owner, token, now.Add(ttl));
        }

        return ValueTask.FromResult<IDistributedLease?>(new InMemoryLease(this, resourceKey, owner, token, ttl, _time));
    }

    private bool ExtendLease(string resourceKey, Guid owner, TimeSpan ttl)
    {
        lock (_leaseLock)
        {
            var now = _time.GetUtcNow();
            if (_leases.TryGetValue(resourceKey, out var held) && held.Owner == owner && held.ExpiresAt > now)
            {
                _leases[resourceKey] = held with { ExpiresAt = now.Add(ttl) };
                return true;
            }

            return false;
        }
    }

    private void ReleaseLease(string resourceKey, Guid owner)
    {
        lock (_leaseLock)
        {
            if (_leases.TryGetValue(resourceKey, out var held) && held.Owner == owner)
            {
                _leases.Remove(resourceKey);
            }
        }
    }

    private sealed class InMemoryLease : DistributedLeaseBase
    {
        private readonly InMemoryClusterStateProvider _owner;
        private readonly Guid _ownerId;
        private readonly TimeSpan _ttl;

        public InMemoryLease(InMemoryClusterStateProvider owner, string resourceKey, Guid ownerId, long token, TimeSpan ttl, TimeProvider time)
            : base(time, ttl, resourceKey, token, NullLogger.Instance)
        {
            _owner = owner;
            _ownerId = ownerId;
            _ttl = ttl;
            StartHeartbeat();
        }

        protected override ValueTask<bool> TryExtendAsync(CancellationToken ct) =>
            ValueTask.FromResult(_owner.ExtendLease(ResourceKey, _ownerId, _ttl));

        protected override ValueTask ReleaseAsync()
        {
            _owner.ReleaseLease(ResourceKey, _ownerId);
            return ValueTask.CompletedTask;
        }
    }

    public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        lock (_slotLock)
        {
            var now = _time.GetUtcNow();
            if (!_slots.TryGetValue(setKey, out var set))
            {
                set = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
                _slots[setKey] = set;
            }

            var expiredKeys = new List<string>();
            foreach (var (m, exp) in set)
            {
                if (exp <= now)
                {
                    expiredKeys.Add(m);
                }
            }
            foreach (var k in expiredKeys)
            {
                set.Remove(k);
            }

            if (set.TryGetValue(member, out _))
            {
                set[member] = now.Add(ttl);
                return ValueTask.FromResult<bool?>(true);
            }

            if (set.Count >= limit)
            {
                return ValueTask.FromResult<bool?>(false);
            }

            set[member] = now.Add(ttl);
            return ValueTask.FromResult<bool?>(true);
        }
    }

    public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        lock (_slotLock)
        {
            var now = _time.GetUtcNow();
            if (_slots.TryGetValue(setKey, out var set))
            {
                if (set.TryGetValue(member, out var exp) && exp > now)
                {
                    set[member] = now.Add(ttl);
                    return ValueTask.FromResult(true);
                }
                set.Remove(member);
            }

            return ValueTask.FromResult(false);
        }
    }

    public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        lock (_slotLock)
        {
            if (_slots.TryGetValue(setKey, out var set))
            {
                set.Remove(member);
                if (set.Count == 0)
                {
                    _slots.Remove(setKey);
                }
            }
        }

        return ValueTask.CompletedTask;
    }

    private sealed class SubscriptionLease : IAsyncDisposable
    {
        private readonly Func<ValueTask> _dispose;
        public SubscriptionLease(Func<ValueTask> dispose) => _dispose = dispose;
        public ValueTask DisposeAsync() => _dispose();
    }

    private sealed class LockLease : IAsyncDisposable
    {
        private readonly SemaphoreSlim _semaphore;
        private int _disposed;

        public LockLease(SemaphoreSlim semaphore) => _semaphore = semaphore;

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _semaphore.Release();
            }
            return ValueTask.CompletedTask;
        }
    }
}
