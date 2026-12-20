using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Distributed;

namespace Autheris.Api.Security;

/// <summary>
/// RR-L2-03: Brute-force throttling per (user, client IP) and a short-lived cache of verified credentials for
/// Basic authentication. State is bound to the <see cref="BasicAuthOptions"/> instance (singleton in production),
/// so every configuration gets its own isolated guard.
/// </summary>
internal sealed class BasicAuthAttemptGuard
{
    internal const int MaxTrackedEntries = 10_000;

    /// <summary>Entries one eviction scan of a full table tries to free, so the O(n) scan amortizes over this many new keys.</summary>
    internal const int EvictionBatch = MaxTrackedEntries / 10;

    /// <summary>
    /// After a scan of a full table that could not free a whole batch (most entries are active lockouts), the next scan waits this
    /// long. New keys meanwhile fail closed, so the scan cost stays bounded however the table is filled.
    /// </summary>
    internal static readonly TimeSpan EvictionScanBackoff = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Atomic failure increment, TTL sliding window initialization, and lockout flag setting via Lua script.
    /// </summary>
    private const string AtomicRecordFailureScript = """
        local count = redis.call('INCR', KEYS[1])
        if count == 1 or redis.call('TTL', KEYS[1]) == -1 then
            redis.call('EXPIRE', KEYS[1], ARGV[1])
        end
        if count >= tonumber(ARGV[2]) then
            redis.call('SET', KEYS[2], '1', 'EX', ARGV[1])
        end
        return count
        """;

    private static readonly ConditionalWeakTable<BasicAuthOptions, BasicAuthAttemptGuard> Guards = new();

    private readonly ConcurrentDictionary<string, FailureState> _failures = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SuccessEntry> _successes = new(StringComparer.Ordinal);
    private readonly byte[] _cacheKey = RandomNumberGenerator.GetBytes(32);
    private readonly int _maxFailedAttempts;
    private readonly int _maxFailedAttemptsPerIp;
    private readonly TimeSpan _window;
    private readonly TimeSpan _successLifetime;
    private readonly TimeProvider _timeProvider;
    private readonly Microsoft.Extensions.Caching.Distributed.IDistributedCache? _distributedCache;
    private readonly StackExchange.Redis.IConnectionMultiplexer? _redis;
    private readonly string? _markerKeyRef;
    private byte[]? _sharedMarkerKey;
    private int _sharedMarkerKeyResolved;
    private readonly object _evictionGate = new();
    private long _nextEvictionScanTicks;

    internal int TrackedFailureCount => _failures.Count;

    private sealed class FailureState
    {
        public int Count;
        public DateTimeOffset WindowStart;
        public DateTimeOffset? LockedUntil;
        public DateTimeOffset LastFailure;
    }

    private sealed record SuccessEntry(string Username, DateTimeOffset ExpiresAt);

    internal BasicAuthAttemptGuard(
        BasicAuthOptions options,
        TimeProvider? timeProvider = null,
        Microsoft.Extensions.Caching.Distributed.IDistributedCache? distributedCache = null,
        StackExchange.Redis.IConnectionMultiplexer? redis = null)
    {
        _maxFailedAttempts = Math.Max(1, options.MaxFailedAttempts);
        _maxFailedAttemptsPerIp = Math.Max(_maxFailedAttempts, options.MaxFailedAttemptsPerIp);
        _window = TimeSpan.FromSeconds(Math.Max(1, options.FailureWindowSeconds));
        _successLifetime = TimeSpan.FromSeconds(Math.Clamp(options.SuccessCacheSeconds, 0, 300));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _distributedCache = distributedCache;
        _redis = redis;
        _markerKeyRef = string.IsNullOrWhiteSpace(options.MarkerKeyRef) ? null : options.MarkerKeyRef;
    }

    /// <summary>
    /// provides the key of the cluster-shared marker (derived from the secret behind<c>MarkerKeyRef</c>). Resolved at most once;
    /// a failure or an empty secret leaves the shared marker disabled (every replica verifies itself: fail closed, never open).
    /// </summary>
    internal void ConfigureSharedMarker(Func<string, byte[]?> resolveSecret)
    {
        if (_markerKeyRef == null || _distributedCache == null || Interlocked.Exchange(ref _sharedMarkerKeyResolved, 1) != 0)
        {
            return;
        }

        try
        {
            var ikm = resolveSecret(_markerKeyRef);
            if (ikm is { Length: > 0 })
            {
                _sharedMarkerKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt: null, info: Encoding.UTF8.GetBytes("autheris/basicauth/verified-marker/v1"));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _sharedMarkerKey = null;
            Volatile.Write(ref _sharedMarkerKeyResolved, 0);
        }
    }

    /// <summary>Changes whenever the stored password hash of the user changes, so a marker never outlives a credential rotation.</summary>
    internal static string CredentialVersion(string storedPasswordHash) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("basic-credential-v1\0" + storedPasswordHash)))[..16];

    internal static string BuildMarkerKey(byte[] key, string authorizationHeader, string credentialVersion) =>
        "autheris:basicok:" + Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(authorizationHeader + "\0" + credentialVersion)));

    /// <summary>Cluster-shared verified marker lookup. Any cache failure is a miss (the caller then verifies the password itself).</summary>
    public async ValueTask<string?> TryGetSharedSuccessAsync(string authorizationHeader, string credentialVersion, CancellationToken ct = default)
    {
        var key = _sharedMarkerKey;
        if (key == null || _distributedCache == null || _successLifetime <= TimeSpan.Zero)
        {
            return null;
        }

        try
        {
            var user = await _distributedCache.GetStringAsync(BuildMarkerKey(key, authorizationHeader, credentialVersion), ct).ConfigureAwait(false);
            return string.IsNullOrEmpty(user) ? null : user;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    public async ValueTask CacheSharedSuccessAsync(string authorizationHeader, string credentialVersion, string username, CancellationToken ct = default)
    {
        var key = _sharedMarkerKey;
        if (key == null || _distributedCache == null || _successLifetime <= TimeSpan.Zero)
        {
            return;
        }

        try
        {
            await _distributedCache.SetStringAsync(
                BuildMarkerKey(key, authorizationHeader, credentialVersion),
                username,
                new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = _successLifetime },
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The marker is an optimisation only.
        }
    }

    public static BasicAuthAttemptGuard For(
        BasicAuthOptions options,
        Microsoft.Extensions.Caching.Distributed.IDistributedCache? distributedCache = null,
        StackExchange.Redis.IConnectionMultiplexer? redis = null) =>
        Guards.GetValue(options, o => new BasicAuthAttemptGuard(o, null, distributedCache, redis));

    public static string BuildAttemptKey(string username, string? clientIp) =>
        username.ToUpperInvariant() + "|" + NormalizeIp(clientIp);

    /// <summary>
    /// Review E-13/A-4: key for the failures of one client address over all user names. Spraying one password over many
    /// accounts never trips the per-(user, IP) counter, but does trip this one.
    /// </summary>
    public static string BuildIpKey(string? clientIp) => "*IP*|" + NormalizeIp(clientIp);

    /// <summary>
    /// SR-P2-04 / SR15-11: Formats Redis failure counter key with hash tags {...} to prevent CROSSSLOT errors in Redis Cluster.
    /// </summary>
    public static string BuildFailKey(string attemptKey) => $"autheris:fail:{{{attemptKey}}}";

    /// <summary>
    /// SR-P2-04 / SR15-11: Formats Redis lockout flag key with hash tags {...} to prevent CROSSSLOT errors in Redis Cluster.
    /// </summary>
    public static string BuildLockoutKey(string attemptKey) => $"autheris:lockout:{{{attemptKey}}}";

    /// <summary>The (higher) failure limit that applies to <see cref="BuildIpKey"/>.</summary>
    public int MaxFailedAttemptsPerIp => _maxFailedAttemptsPerIp;

    /// <summary>
    /// Review A-4: IPv6 clients usually own a whole /64, so addresses are grouped by their /64 prefix; an attacker
    /// cannot rotate through addresses to reset the counter. IPv4-mapped addresses count as IPv4.
    /// </summary>
    internal static string NormalizeIp(string? clientIp)
    {
        if (string.IsNullOrWhiteSpace(clientIp))
        {
            return "unknown";
        }

        if (!System.Net.IPAddress.TryParse(clientIp, out var ip))
        {
            return clientIp;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            return ip.MapToIPv4().ToString();
        }

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            var bytes = ip.GetAddressBytes();
            return Convert.ToHexString(bytes, 0, 8).ToLowerInvariant() + "::/64";
        }

        return ip.ToString();
    }

    public async ValueTask<bool> IsLockedOutAsync(string attemptKey, CancellationToken ct = default)
    {
        // True when a healthy distributed store answered: it is authoritative, so a full local table never fails closed then.
        var distributedAnswered = false;
        if (_redis != null && _redis.IsConnected)
        {
            try
            {
                var db = _redis.GetDatabase();
                if (await db.KeyExistsAsync(BuildLockoutKey(attemptKey)).ConfigureAwait(false))
                {
                    return true;
                }

                distributedAnswered = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Fall back to in-memory tracking on cache failure
            }
        }
        else if (_distributedCache != null)
        {
            try
            {
                var val = await _distributedCache.GetStringAsync(BuildLockoutKey(attemptKey), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(val))
                {
                    return true;
                }

                distributedAnswered = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Fall back to in-memory tracking on cache communication failure
            }
        }

        var now = _timeProvider.GetUtcNow();
        if (!_failures.TryGetValue(attemptKey, out var state))
        {
            // Without a healthy distributed store the local table is the only lockout store: a key it cannot track because the
            // table is saturated with active lockouts counts as locked out (fail closed).
            return !distributedAnswered && IsSaturated(now);
        }

        lock (state)
        {
            if (state.LockedUntil is { } until)
            {
                if (now < until)
                {
                    return true;
                }

                _failures.TryRemove(attemptKey, out _);
            }

            return false;
        }
    }

    public async ValueTask RecordFailureAsync(string attemptKey, int? maxAttempts = null, CancellationToken ct = default)
    {
        int limit = Math.Max(1, maxAttempts ?? _maxFailedAttempts);
        var now = _timeProvider.GetUtcNow();

        if (_redis != null && _redis.IsConnected)
        {
            try
            {
                var db = _redis.GetDatabase();
                var failKey = BuildFailKey(attemptKey);
                var lockoutKey = BuildLockoutKey(attemptKey);
                var windowSeconds = (long)Math.Max(1, _window.TotalSeconds);

                StackExchange.Redis.RedisKey[] keys = [failKey, lockoutKey];
                StackExchange.Redis.RedisValue[] values = [windowSeconds, limit];
                await db.ScriptEvaluateAsync(AtomicRecordFailureScript, keys, values).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Fall back to in-memory tracking
            }
        }
        else if (_distributedCache != null)
        {
            try
            {
                string key = BuildFailKey(attemptKey);
                string? current = await _distributedCache.GetStringAsync(key, ct).ConfigureAwait(false);
                int count = int.TryParse(current, out int c) ? c + 1 : 1;
                await _distributedCache.SetStringAsync(key, count.ToString(), new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = _window
                }, ct).ConfigureAwait(false);

                if (count >= limit)
                {
                    await _distributedCache.SetStringAsync(BuildLockoutKey(attemptKey), "1", new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions
                    {
                        AbsoluteExpirationRelativeToNow = _window
                    }, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Fall back to in-memory tracking
            }
        }

        if (!_failures.TryGetValue(attemptKey, out var state))
        {
            if (_failures.Count >= MaxTrackedEntries && !TryMakeRoom(now))
            {
                // The key stays untracked locally: a healthy distributed store keeps counting it, otherwise IsLockedOutAsync fails
                // closed for it while the table is saturated.
                return;
            }

            state = _failures.GetOrAdd(attemptKey, _ => new FailureState { WindowStart = now, LastFailure = now });
        }

        lock (state)
        {
            if (now - state.WindowStart > _window)
            {
                state.Count = 0;
                state.WindowStart = now;
            }

            state.Count++;
            state.LastFailure = now;
            if (state.Count >= limit)
            {
                state.LockedUntil = now + _window;
            }
        }
    }
    public async ValueTask RecordSuccessAsync(string attemptKey, CancellationToken ct = default)
    {
        if (_redis != null && _redis.IsConnected)
        {
            try
            {
                var db = _redis.GetDatabase();
                await db.KeyDeleteAsync([BuildFailKey(attemptKey), BuildLockoutKey(attemptKey)]).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
            }
        }
        else if (_distributedCache != null)
        {
            try
            {
                await _distributedCache.RemoveAsync(BuildFailKey(attemptKey), ct).ConfigureAwait(false);
                await _distributedCache.RemoveAsync(BuildLockoutKey(attemptKey), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
            }
        }

        _failures.TryRemove(attemptKey, out _);
    }

    public bool TryGetCachedSuccess(string authorizationHeader, out string username)
    {
        username = string.Empty;
        if (_successLifetime <= TimeSpan.Zero)
        {
            return false;
        }

        var key = HashHeader(authorizationHeader);
        if (_successes.TryGetValue(key, out var entry))
        {
            if (_timeProvider.GetUtcNow() < entry.ExpiresAt)
            {
                username = entry.Username;
                return true;
            }

            _successes.TryRemove(key, out _);
        }

        return false;
    }

    public void CacheSuccess(string authorizationHeader, string username)
    {
        if (_successLifetime <= TimeSpan.Zero)
        {
            return;
        }

        var now = _timeProvider.GetUtcNow();
        if (_successes.Count >= MaxTrackedEntries)
        {
            foreach (var kv in _successes)
            {
                if (kv.Value.ExpiresAt <= now)
                {
                    _successes.TryRemove(kv.Key, out _);
                }
            }

            if (_successes.Count >= MaxTrackedEntries)
            {
                return;
            }
        }

        _successes[HashHeader(authorizationHeader)] = new SuccessEntry(username, now + _successLifetime);
    }

    /// <summary>True while the table is full and the next eviction scan is not yet due: new keys then fail closed.</summary>
    private bool IsSaturated(DateTimeOffset now) =>
        now.UtcTicks < Volatile.Read(ref _nextEvictionScanTicks) && _failures.Count >= MaxTrackedEntries;

    /// <summary>
    /// Frees room for a new key in a full table: expired entries first, then the least recently failed entries that are not locked
    /// out. Active lockouts are never evicted. Returns false when no room could be made (the new key then fails closed).
    /// </summary>
    private bool TryMakeRoom(DateTimeOffset now)
    {
        lock (_evictionGate)
        {
            if (_failures.Count < MaxTrackedEntries)
            {
                return true;
            }

            if (now.UtcTicks < Volatile.Read(ref _nextEvictionScanTicks))
            {
                return false;
            }

            if (EvictExpiredAndOldestUnlocked(now) < EvictionBatch)
            {
                Volatile.Write(ref _nextEvictionScanTicks, (now + EvictionScanBackoff).UtcTicks);
            }

            return _failures.Count < MaxTrackedEntries;
        }
    }

    private int EvictExpiredAndOldestUnlocked(DateTimeOffset now)
    {
        var freed = 0;

        // Min-heap on the negated last-failure time: the root is the most recent of the kept candidates, so the heap keeps the
        // EvictionBatch least recently failed entries in O(n log EvictionBatch).
        var oldest = new PriorityQueue<KeyValuePair<string, FailureState>, long>(EvictionBatch);
        foreach (var kv in _failures)
        {
            var state = kv.Value;
            long lastFailureTicks;
            lock (state)
            {
                if (IsExpired(state, now))
                {
                    if (_failures.TryRemove(kv))
                    {
                        freed++;
                    }

                    continue;
                }

                if (state.LockedUntil is not null)
                {
                    continue;
                }

                lastFailureTicks = state.LastFailure.UtcTicks;
            }

            if (oldest.Count < EvictionBatch)
            {
                oldest.Enqueue(kv, -lastFailureTicks);
            }
            else if (oldest.TryPeek(out _, out var newestKept) && -lastFailureTicks > newestKept)
            {
                oldest.EnqueueDequeue(kv, -lastFailureTicks);
            }
        }

        var needed = Math.Max(0, EvictionBatch - freed);
        while (oldest.Count > needed)
        {
            oldest.Dequeue();
        }

        while (oldest.TryDequeue(out var candidate, out _))
        {
            lock (candidate.Value)
            {
                // Re-checked under the entry lock: an entry that locked out since the scan is kept.
                if (candidate.Value.LockedUntil is null && _failures.TryRemove(candidate))
                {
                    freed++;
                }
            }
        }

        return freed;
    }

    private bool IsExpired(FailureState state, DateTimeOffset now) =>
        state.LockedUntil is { } until ? now >= until : now - state.WindowStart > _window;

    // Keyed HMAC so the cache never stores credentials (or an offline-crackable plain hash) in memory.
    private string HashHeader(string authorizationHeader) =>
        Convert.ToHexString(HMACSHA256.HashData(_cacheKey, Encoding.UTF8.GetBytes(authorizationHeader)));
}
