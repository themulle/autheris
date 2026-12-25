namespace Autheris.Infrastructure.State;

using System;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Diagnostics.Metrics;
using StackExchange.Redis;

/// <summary>
/// K-K14: Enterprise Redis cluster state provider.
/// Implements distributed state, distributed locking, and pub/sub cache invalidation.
/// </summary>
public sealed class RedisClusterStateProvider : IDistributedClusterStateProvider
{
    private readonly IConnectionMultiplexer _multiplexer;
    private readonly ILogger<RedisClusterStateProvider> _logger;
    private readonly string _prefix;
    private readonly TimeProvider _time;

    public RedisClusterStateProvider(
        IConnectionMultiplexer multiplexer,
        IOptions<CachingOptions> options,
        ILogger<RedisClusterStateProvider> logger,
        TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
        _multiplexer = multiplexer ?? throw new ArgumentNullException(nameof(multiplexer));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        ArgumentNullException.ThrowIfNull(options);

        var instance = options.Value.Redis.InstanceName;
        if (string.IsNullOrWhiteSpace(instance))
        {
            instance = "Autheris:";
        }
        else if (!instance.EndsWith(':', StringComparison.Ordinal))
        {
            instance += ":";
        }

        _prefix = instance + "state:";
        ClusterStateConnectivity.Shared.Track(_multiplexer);
    }

    private static readonly Meter Meter = new("Autheris.Core");
    private static readonly Counter<long> RedisFailures = Meter.CreateCounter<long>(
        "autheris.redis.failures", description: "Number of Redis errors");
    private static readonly Counter<long> ClusterLeaseEvents = Meter.CreateCounter<long>(
        "autheris.cluster.lease.events", description: "Number of distributed lease events");

    /// <summary>Prometheus series <c>autheris_core_autheris_cluster_state_connected</c>; the shipped Redis alert fires on 0.</summary>
    public const string ConnectedGaugeName = "autheris_cluster_state_connected";

    // 1 while the Redis connections of the cluster state providers in this process are connected, 0 otherwise; no series without a
    // Redis-backed provider (single-node in-memory state), so the shipped alert cannot fire there.
    internal static readonly ObservableGauge<int> ConnectedGauge = Meter.CreateObservableGauge(
        ConnectedGaugeName,
        ClusterStateConnectivity.Shared.Observe,
        description: "1 while the Redis cluster state store is connected, 0 while it is not");

    private static void RecordRedisFailure(string operation) =>
        RedisFailures.Add(1,
            new KeyValuePair<string, object?>("autheris.redis.component", "cluster_state"),
            new KeyValuePair<string, object?>("autheris.redis.operation", operation));

    private static void RecordLeaseEvent(string reason) =>
        ClusterLeaseEvents.Add(1, new KeyValuePair<string, object?>("reason", reason));

    // Acquire: KEYS[1]=lease key, KEYS[2]=fence counter (no TTL, so tokens stay strictly increasing), ARGV[1]=owner, ARGV[2]=ttl ms, ARGV[3]=fence seed (unix ms * 1000).
    // The seed keeps tokens above those of a previous generation when the counter was lost (restart without persistence).
    private const string AcquireLeaseScript = @"
if redis.call('EXISTS', KEYS[1]) == 1 then return -1 end
if redis.call('EXISTS', KEYS[2]) == 0 then redis.call('SET', KEYS[2], ARGV[3]) end
redis.call('INCR', KEYS[2])
local f_str = redis.call('GET', KEYS[2])
redis.call('SET', KEYS[1], ARGV[1] .. ':' .. f_str, 'PX', ARGV[2])
return f_str
";

    private const string ExtendLeaseScript = @"
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return 0
";

    private const string ReleaseLeaseScript = @"
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
";

    // Slot scripts: KEYS[1] = setKey, ARGV[1] = member, ARGV[2] = limit, ARGV[3] = nowMs, ARGV[4] = expiryMs, ARGV[5] = ttlMs
    private const string AcquireSlotScript = @"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[3])
local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
if score then
    redis.call('ZADD', KEYS[1], ARGV[4], ARGV[1])
    redis.call('PEXPIRE', KEYS[1], ARGV[5])
    return 1
end
local count = redis.call('ZCARD', KEYS[1])
if count < tonumber(ARGV[2]) then
    redis.call('ZADD', KEYS[1], ARGV[4], ARGV[1])
    redis.call('PEXPIRE', KEYS[1], ARGV[5])
    return 1
else
    return 0
end
";

    private const string RenewSlotScript = @"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[2])
local score = redis.call('ZSCORE', KEYS[1], ARGV[1])
if score then
    redis.call('ZADD', KEYS[1], ARGV[3], ARGV[1])
    redis.call('PEXPIRE', KEYS[1], ARGV[4])
    return 1
else
    return 0
end
";

    private string BuildKey(string key) => _prefix + key;

    /// <summary>
    /// Infrastructure failures (connection, timeout, Redis server errors) are surfaced as
    /// <see cref="ClusterStateUnavailableException"/>; anything else (programming errors, cancellation) is not masked.
    /// </summary>
    private static bool IsInfrastructureFailure(Exception ex) =>
        ex is RedisException or TimeoutException or System.IO.IOException or System.Net.Sockets.SocketException or ObjectDisposedException;

    private ClusterStateUnavailableException Unavailable(string operation, string key, Exception ex)
    {
        RecordRedisFailure(operation);
        _logger.LogWarning(ex, "Redis cluster state operation {Operation} failed for key {Key}.", operation, LogSanitizer.Sanitize(key));
        return new ClusterStateUnavailableException(operation, key, ex);
    }

    public async ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        try
        {
            var db = _multiplexer.GetDatabase();
            var val = await db.StringGetAsync((RedisKey)BuildKey(key)).ConfigureAwait(false);
            if (val.IsNullOrEmpty)
            {
                return default;
            }

            return JsonSerializer.Deserialize<T>(val.ToString());
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("get", key, ex);
        }
    }

    public async ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);
        try
        {
            var db = _multiplexer.GetDatabase();
            var serialized = JsonSerializer.Serialize(value);
            if (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue)
            {
                await db.StringSetAsync((RedisKey)BuildKey(key), (RedisValue)serialized).ConfigureAwait(false);
            }
            else
            {
                await db.StringSetAsync((RedisKey)BuildKey(key), (RedisValue)serialized, ttl).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("set", key, ex);
        }
    }

    public async ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(value);
        try
        {
            var db = _multiplexer.GetDatabase();
            var serialized = JsonSerializer.Serialize(value);
            if (ttl <= TimeSpan.Zero || ttl == TimeSpan.MaxValue)
            {
                return await db.StringSetAsync((RedisKey)BuildKey(key), (RedisValue)serialized, expiry: null, when: When.NotExists).ConfigureAwait(false);
            }

            return await db.StringSetAsync((RedisKey)BuildKey(key), (RedisValue)serialized, ttl, when: When.NotExists).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("set_if_not_exists", key, ex);
        }
    }

    public async ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        try
        {
            var db = _multiplexer.GetDatabase();
            return await db.KeyDeleteAsync((RedisKey)BuildKey(key)).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("remove", key, ex);
        }
    }

    public async ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)BuildKey(key);
            var ttlMs = ttl > TimeSpan.Zero && ttl < TimeSpan.MaxValue ? (long)ttl.TotalMilliseconds : 0L;

            // One script: the counter never exists without its lifetime, even when an earlier call was interrupted.
            var result = await db.ScriptEvaluateAsync(IncrementWithTtlScript, [redisKey], [delta, ttlMs]).ConfigureAwait(false);
            var value = (long)result;
            return value;
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            // Documented contract: null means "store unavailable" for counters (never "zero").
            RecordRedisFailure("increment");
            _logger.LogWarning(ex, "Failed to increment counter {Key} in Redis state store.", LogSanitizer.Sanitize(key));
            return null;
        }
    }

    private const string IncrementWithTtlScript = @"
local value = redis.call('INCRBY', KEYS[1], ARGV[1])
local ttl_ms = tonumber(ARGV[2])
if ttl_ms > 0 and redis.call('PTTL', KEYS[1]) < 0 then
    redis.call('PEXPIRE', KEYS[1], ttl_ms)
end
return value
";

    private const string TryConsumeBudgetScript = @"
local current = redis.call('GET', KEYS[1])
if not current then
    current = 0
else
    current = tonumber(current)
end
local cost = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])

if current + cost <= limit then
    local new_val = redis.call('INCRBY', KEYS[1], cost)
    if ttl_ms > 0 and (current == 0 or redis.call('PTTL', KEYS[1]) < 0) then
        redis.call('PEXPIRE', KEYS[1], ttl_ms)
    end
    return {1, new_val}
else
    return {0, current}
end
";

    public async ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(
        string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)BuildKey(key);
            var ttlMs = (ttl > TimeSpan.Zero && ttl < TimeSpan.MaxValue) ? Math.Max(1L, (long)Math.Ceiling(ttl.TotalMilliseconds)) : 0L;

            var res = await db.ScriptEvaluateAsync(
                TryConsumeBudgetScript,
                [redisKey],
                [cost, limit, ttlMs]).ConfigureAwait(false);

            var arr = (RedisResult[]?)res;
            if (arr is { Length: 2 })
            {
                var success = (long)arr[0] == 1;
                var total = (long)arr[1];
                return (success ? BudgetConsumeOutcome.Consumed : BudgetConsumeOutcome.Exhausted, total);
            }

            return (BudgetConsumeOutcome.StoreUnavailable, 0);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            RecordRedisFailure("consume_budget");
            _logger.LogError(ex, "Failed to execute atomic budget consume script for key {Key} in Redis state store.", LogSanitizer.Sanitize(key));
            return (BudgetConsumeOutcome.StoreUnavailable, 0);
        }
    }

    public async ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        try
        {
            var sub = _multiplexer.GetSubscriber();
            var serialized = JsonSerializer.Serialize(payload);
            await sub.PublishAsync(RedisChannel.Literal(BuildKey(channel)), (RedisValue)serialized).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("publish", channel, ex);
        }
    }

    public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(channel);
        ArgumentNullException.ThrowIfNull(handler);

        var redisChannel = RedisChannel.Literal(BuildKey(channel));
        var sub = _multiplexer.GetSubscriber();
        Action<RedisChannel, RedisValue> redisHandler = (ch, msg) =>
        {
            if (msg.IsNullOrEmpty) return;
            try
            {
                var payload = JsonSerializer.Deserialize<T>(msg.ToString());
                if (payload != null)
                {
                    _ = InvokeHandlerAsync(handler, payload, channel);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing cluster event from channel {Channel}.", LogSanitizer.Sanitize(channel));
            }
        };

        sub.Subscribe(redisChannel, redisHandler);

        return new RedisSubscriptionLease(sub, redisChannel, redisHandler);
    }

    private async Task InvokeHandlerAsync<T>(Func<T, ValueTask> handler, T payload, string channel)
    {
        try
        {
            await handler(payload).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            RecordRedisFailure("handler");
            _logger.LogError(ex, "Cluster event handler failed for channel {Channel}.", LogSanitizer.Sanitize(channel));
        }
    }

    public async ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
        try
        {
            var db = _multiplexer.GetDatabase();
            var lockKey = (RedisKey)(_prefix + "lock:" + resourceKey);
            var lockValue = (RedisValue)Guid.NewGuid().ToString("N");

            var acquired = await db.LockTakeAsync(lockKey, lockValue, expiry).ConfigureAwait(false);
            if (!acquired)
            {
                return null;
            }

            return new RedisLockLease(db, lockKey, lockValue);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            // null is reserved for "lock busy"; an unreachable store must not look like a busy lock.
            throw Unavailable("lock", resourceKey, ex);
        }
    }

    public async ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ttl, TimeSpan.Zero);
        if (resourceKey.AsSpan().IndexOfAny('{', '}') >= 0)
        {
            // Braces delimit the hash tag; a key containing them could collide with another resource's tag.
            throw new ArgumentException("Lease resource keys must not contain '{' or '}'.", nameof(resourceKey));
        }

        try
        {
            var db = _multiplexer.GetDatabase();
            // The braces keep the lease and fence keys in one hash slot on clustered Redis.
            var leaseKey = (RedisKey)(_prefix + "lease:{" + resourceKey + "}");
            var fenceKey = (RedisKey)(_prefix + "lease:{" + resourceKey + "}:fence");
            var owner = Guid.NewGuid().ToString("N");
            var ttlMs = (long)ttl.TotalMilliseconds;

            var result = await db.ScriptEvaluateAsync(AcquireLeaseScript, [leaseKey, fenceKey], [owner, ttlMs, _time.GetUtcNow().ToUnixTimeMilliseconds() * 1000]).ConfigureAwait(false);
            var fence = long.Parse(result.ToString()!, System.Globalization.CultureInfo.InvariantCulture);
            if (fence < 0)
            {
                return null;
            }

            return new RedisLease(this, db, leaseKey, owner + ":" + fence.ToString(System.Globalization.CultureInfo.InvariantCulture), resourceKey, fence, ttl);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            throw Unavailable("lease", resourceKey, ex);
        }
    }

    private sealed class RedisLease : DistributedLeaseBase
    {
        private readonly RedisClusterStateProvider _provider;
        private readonly IDatabase _db;
        private readonly RedisKey _key;
        private readonly RedisValue _value;
        private readonly long _ttlMs;

        public RedisLease(RedisClusterStateProvider provider, IDatabase db, RedisKey key, string value, string resourceKey, long token, TimeSpan ttl)
            : base(provider._time, ttl, resourceKey, token, provider._logger)
        {
            _provider = provider;
            _db = db;
            _key = key;
            _value = value;
            _ttlMs = (long)ttl.TotalMilliseconds;
            StartHeartbeat();
        }

        protected override async ValueTask<bool> TryExtendAsync(CancellationToken ct)
        {
            try
            {
                var result = await _db.ScriptEvaluateAsync(ExtendLeaseScript, [_key], [_value, _ttlMs]).ConfigureAwait(false);
                return (long)result == 1;
            }
            catch (Exception ex) when (IsInfrastructureFailure(ex))
            {
                throw _provider.Unavailable("lease_extend", ResourceKey, ex);
            }
        }

        protected override async ValueTask ReleaseAsync()
        {
            try
            {
                await _db.ScriptEvaluateAsync(ReleaseLeaseScript, [_key], [_value]).ConfigureAwait(false);
            }
            catch (Exception ex) when (IsInfrastructureFailure(ex))
            {
                throw _provider.Unavailable("lease_release", ResourceKey, ex);
            }
        }

        protected override void OnLeaseLost(string reason) => RecordLeaseEvent(reason);

        protected override void OnRenewFailure() => RecordLeaseEvent("renew_failure");
    }

    public async ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = BuildKey(setKey);
            var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
            var ttlMs = (long)Math.Max(1000, ttl.TotalMilliseconds);
            var expiryMs = nowMs + ttlMs;

            var result = (int)await db.ScriptEvaluateAsync(
                AcquireSlotScript,
                new RedisKey[] { redisKey },
                new RedisValue[] { member, limit, nowMs, expiryMs, ttlMs }).ConfigureAwait(false);

            return result == 1;
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            RecordRedisFailure("TryAcquireSlot");
            _logger.LogWarning(ex, "Redis cluster state operation TryAcquireSlot failed for key {Key}.", LogSanitizer.Sanitize(setKey));
            return null;
        }
    }

    public async ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = BuildKey(setKey);
            var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
            var ttlMs = (long)Math.Max(1000, ttl.TotalMilliseconds);
            var expiryMs = nowMs + ttlMs;

            var result = (int)await db.ScriptEvaluateAsync(
                RenewSlotScript,
                new RedisKey[] { redisKey },
                new RedisValue[] { member, nowMs, expiryMs, ttlMs }).ConfigureAwait(false);

            return result == 1;
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            RecordRedisFailure("RenewSlot");
            _logger.LogWarning(ex, "Redis cluster state operation RenewSlot failed for key {Key}.", LogSanitizer.Sanitize(setKey));
            return false;
        }
    }

    public async ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(setKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(member);

        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = BuildKey(setKey);
            await db.SortedSetRemoveAsync(redisKey, member).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsInfrastructureFailure(ex))
        {
            RecordRedisFailure("ReleaseSlot");
            _logger.LogWarning(ex, "Redis cluster state operation ReleaseSlot failed for key {Key}.", LogSanitizer.Sanitize(setKey));
        }
    }

    private sealed class RedisSubscriptionLease : IAsyncDisposable
    {
        private readonly ISubscriber _subscriber;
        private readonly RedisChannel _channel;
        private readonly Action<RedisChannel, RedisValue> _handler;

        public RedisSubscriptionLease(ISubscriber subscriber, RedisChannel channel, Action<RedisChannel, RedisValue> handler)
        {
            _subscriber = subscriber;
            _channel = channel;
            _handler = handler;
        }

        public async ValueTask DisposeAsync()
        {
            await _subscriber.UnsubscribeAsync(_channel, _handler).ConfigureAwait(false);
        }
    }

    private sealed class RedisLockLease : IAsyncDisposable
    {
        private readonly IDatabase _db;
        private readonly RedisKey _key;
        private readonly RedisValue _value;
        private int _released;

        public RedisLockLease(IDatabase db, RedisKey key, RedisValue value)
        {
            _db = db;
            _key = key;
            _value = value;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                await _db.LockReleaseAsync(_key, _value).ConfigureAwait(false);
            }
        }
    }
}
