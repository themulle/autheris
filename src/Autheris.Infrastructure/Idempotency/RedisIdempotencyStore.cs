using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;

namespace Autheris.Infrastructure.Idempotency;

public sealed class RedisIdempotencyStore : IClusterWideIdempotencyStore
{
    private readonly IConnectionMultiplexer _multiplexer;
    private readonly ILogger<RedisIdempotencyStore> _logger;
    private readonly string _prefix;
    private readonly JsonSerializerOptions _jsonOptions = new(JsonSerializerDefaults.Web);

    public RedisIdempotencyStore(
        IConnectionMultiplexer multiplexer,
        IOptions<GatewayOptions> options,
        ILogger<RedisIdempotencyStore> logger)
    {
        _multiplexer = multiplexer;
        _logger = logger;
        _prefix = options.Value.Caching.Redis.InstanceName;
        if (!_prefix.EndsWith(':', StringComparison.Ordinal))
        {
            _prefix += ":";
        }
    }

    private static readonly Meter Meter = new("Autheris.Core");
    private static readonly Counter<long> RedisFailures = Meter.CreateCounter<long>(
        "autheris.redis.failures", description: "Number of Redis errors");

    private static void RecordRedisFailure(string operation) =>
        RedisFailures.Add(1,
            new KeyValuePair<string, object?>("autheris.redis.component", "idempotency"),
            new KeyValuePair<string, object?>("autheris.redis.operation", operation));

    private static string HashKey(string? key) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key ?? string.Empty)))[..16];

    public async Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class
    {
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)$"{_prefix}idempotency:v2:{key}";
            var val = await db.StringGetAsync(redisKey).ConfigureAwait(false);
            if (!val.IsNullOrEmpty)
            {
                return JsonSerializer.Deserialize<T>(val.ToString(), _jsonOptions);
            }
        }
        catch (Exception ex)
        {
            RecordRedisFailure("get");
            _logger.LogError(ex, "Failed to fetch idempotency key {KeyHash} from Redis", HashKey(key));
        }
        return null;
    }

    public async Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
    {
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)$"{_prefix}idempotency:v2:{key}";
            var json = JsonSerializer.Serialize(value, _jsonOptions);
            return await db.StringSetAsync(redisKey, json, ttl, When.NotExists).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            RecordRedisFailure("set");
            _logger.LogError(ex, "Failed to set idempotency key {KeyHash} in Redis", HashKey(key));
            return false;
        }
    }

    public async Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
    {
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)$"{_prefix}idempotency:v2:{key}";
            var json = JsonSerializer.Serialize(value, _jsonOptions);
            await db.StringSetAsync(redisKey, json, ttl).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            RecordRedisFailure("set");
            _logger.LogError(ex, "Failed to update idempotency key {KeyHash} in Redis", HashKey(key));
            throw;
        }
    }

    public async Task RemoveAsync(string key, CancellationToken ct = default)
    {
        try
        {
            var db = _multiplexer.GetDatabase();
            var redisKey = (RedisKey)$"{_prefix}idempotency:v2:{key}";
            await db.KeyDeleteAsync(redisKey).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            RecordRedisFailure("delete");
            _logger.LogError(ex, "Failed to remove idempotency key {KeyHash} from Redis", HashKey(key));
            throw;
        }
    }
}
