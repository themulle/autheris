using Autheris.Domain.Options;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Diagnostics.Metrics;
using StackExchange.Redis;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// SEC M-14 (GAP-B): Cluster-wide token revocation store on Redis/Garnet. Key
/// <c>{InstanceName}revoked:{jti|subject}</c> (default <c>Autheris:revoked:...</c>), value = revocation time
/// (Unix milliseconds), Redis expiry = <c>until</c>. Revocations issued on this node are also kept locally, so they
/// stay effective during a Redis outage; revocations of other nodes cannot be seen while Redis is unreachable.
/// </summary>
public sealed class RedisTokenRevocationService : ITokenRevocationService
{
    private readonly IConnectionMultiplexer _multiplexer;
    private readonly ILogger<RedisTokenRevocationService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly InMemoryTokenRevocationService _local;
    private readonly string _prefix;
    private readonly TimeSpan _grace;

    private static readonly Meter Meter = new("Autheris.Core");
    private static readonly Counter<long> RedisFailures = Meter.CreateCounter<long>(
        "autheris.redis.failures", description: "Number of Redis errors");

    private static void RecordRedisFailure(string operation) =>
        RedisFailures.Add(1,
            new KeyValuePair<string, object?>("autheris.redis.component", "revocation"),
            new KeyValuePair<string, object?>("autheris.redis.operation", operation));

    public RedisTokenRevocationService(
        IConnectionMultiplexer multiplexer,
        IOptions<CachingOptions> options,
        ILogger<RedisTokenRevocationService> logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _multiplexer = multiplexer ?? throw new ArgumentNullException(nameof(multiplexer));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _local = new InMemoryTokenRevocationService(_timeProvider);
        _grace = TimeSpan.FromSeconds(Math.Max(0, options.Value.Redis.RevocationLookupGraceSeconds));

        var instance = options.Value.Redis.InstanceName;
        if (string.IsNullOrWhiteSpace(instance))
        {
            instance = "Autheris:";
        }
        else if (!instance.EndsWith(':', StringComparison.Ordinal))
        {
            instance += ":";
        }

        _prefix = instance + "revoked:";

        try
        {
            var sub = _multiplexer.GetSubscriber();
            sub.Subscribe(RedisChannel.Literal(_prefix + "events:revoked"), (ch, msg) =>
            {
                if (msg.IsNullOrEmpty) return;
                if (TryParseEvent(msg.ToString(), out var evKey, out var revokedAt, out var until))
                {
                    _local.Revoke(evKey, revokedAt, until);
                }
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to subscribe to Redis token revocation channel.");
        }
    }

    /// <summary>
    /// Review R4-1: the key may contain '|' (legacy keys written before the single-domain conversion), so the two numeric fields are split from the right.
    /// </summary>
    internal static bool TryParseEvent(string payload, out string key, out DateTimeOffset revokedAt, out DateTimeOffset until)
    {
        key = string.Empty;
        revokedAt = default;
        until = default;
        int last = payload.LastIndexOf('|', StringComparison.Ordinal);
        if (last <= 0)
        {
            return false;
        }

        int prev = payload.LastIndexOf('|', last - 1, StringComparison.Ordinal);
        if (prev <= 0)
        {
            return false;
        }

        if (!long.TryParse(payload.AsSpan(prev + 1, last - prev - 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out var revokedAtMs) ||
            !long.TryParse(payload.AsSpan(last + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out var untilMs))
        {
            return false;
        }

        try
        {
            revokedAt = DateTimeOffset.FromUnixTimeMilliseconds(revokedAtMs);
            until = DateTimeOffset.FromUnixTimeMilliseconds(untilMs);
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        key = payload[..prev];
        return true;
    }

    internal string BuildKey(string normalizedKey) => _prefix + normalizedKey;

    /// <summary>The key prefix of the revocations written before the single-domain conversion (<c>TENANT:&lt;id&gt;|&lt;subject&gt;</c>).</summary>
    internal const string LegacyTenantScopedPrefix = "TENANT:";

    /// <summary>
    /// Set for a day after a complete scan that found no legacy key; starts within that time skip the scan. A replica of the old version that still
    /// runs can write such a key after the scan, so the marker does not stay for good.
    /// </summary>
    internal string LegacyConversionDoneKey => _prefix[..^"revoked:".Length] + "revocation-keys:converted";

    internal static readonly TimeSpan ConversionMarkerLifetime = TimeSpan.FromDays(1);
    private static readonly TimeSpan ConversionRetryInterval = TimeSpan.FromSeconds(5);
    private int _converting;
    private volatile Exception? _conversionFailure;
    private long _nextConversionAt;

    /// <summary>
    /// Whether the legacy keys could be read at startup is not known: until a later attempt succeeds, a token without a known revocation is treated
    /// as if the lookup had failed. Redis cannot tell during an outage whether legacy keys exist, so the gateway starts and stays fail closed.
    /// </summary>
    internal void DeferLegacyConversion(Exception failure) => _conversionFailure = failure;

    /// <summary>Repeats a deferred conversion; returns the failure while it is not done. One caller tries at a time, the others do not wait.</summary>
    private async Task<Exception?> SettleLegacyConversionAsync(CancellationToken ct)
    {
        if (_conversionFailure is not { } failure || Interlocked.CompareExchange(ref _converting, 1, 0) != 0)
        {
            return _conversionFailure;
        }

        try
        {
            if (_timeProvider.GetTimestamp() < _nextConversionAt)
            {
                return failure;
            }

            await ConvertLegacyTenantScopedKeysAsync(ct).ConfigureAwait(false);
            _conversionFailure = null;
            _logger.LogInformation("The legacy token revocations were read after Redis became reachable.");
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _nextConversionAt = _timeProvider.GetTimestamp() + (long)(ConversionRetryInterval.TotalSeconds * _timeProvider.TimestampFrequency);
            _conversionFailure = ex;
            return ex;
        }
        finally
        {
            Volatile.Write(ref _converting, 0);
        }
    }

    /// <summary>
    /// The connected servers that hold every key: one primary without a cluster, all primaries that own slots in a cluster. Fails closed when one of
    /// them is not connected: a legacy revocation that was not read would be lost.
    /// </summary>
    private List<IServer> RequireAllPrimaries()
    {
        var connected = _multiplexer.GetEndPoints().Select(e => _multiplexer.GetServer(e)).Where(static s => s.IsConnected && !s.IsReplica).ToList();
        if (connected.Find(static s => s.ServerType == ServerType.Cluster) is { } member)
        {
            var owners = member.ClusterConfiguration?.Nodes.Where(static n => !n.IsReplica && n.Slots.Count > 0).ToList() ?? [];
            connected = owners.ConvertAll(n => n.EndPoint is { } endpoint ? _multiplexer.GetServer(endpoint) : null!);
            if (connected.Exists(static s => s is null || !s.IsConnected))
            {
                connected = [];
            }
        }

        return connected.Count > 0
            ? connected
            : throw new InvalidOperationException("Legacy token revocations could not be converted: not every Redis primary was reachable.");
    }

    /// <summary>
    /// One-time conversion: every legacy tenant-scoped revocation becomes the non-admin key of the same subject with the same
    /// revocation time and the remaining expiry, so a token revoked before the upgrade stays revoked. Idempotent; a later revocation time
    /// of an existing non-admin key wins. Returns the number of converted keys.
    /// </summary>
    public async Task<int> ConvertLegacyTenantScopedKeysAsync(CancellationToken ct = default)
    {
        var converted = 0;
        var db = _multiplexer.GetDatabase();
        if (!(await db.StringGetAsync(LegacyConversionDoneKey).ConfigureAwait(false)).IsNullOrEmpty)
        {
            return 0;
        }

        foreach (var server in RequireAllPrimaries())
        {
            await foreach (var key in server.KeysAsync(pattern: _prefix + LegacyTenantScopedPrefix + "*").WithCancellation(ct).ConfigureAwait(false))
            {
                var name = key.ToString();
                var separator = name.IndexOf('|', _prefix.Length + LegacyTenantScopedPrefix.Length, StringComparison.Ordinal);
                if (separator < 0 || separator == name.Length - 1)
                {
                    continue;
                }

                var value = await db.StringGetAsync(key).ConfigureAwait(false);
                var ttl = await db.KeyTimeToLiveAsync(key).ConfigureAwait(false);
                if (value.IsNullOrEmpty || ttl is not { } remaining || remaining <= TimeSpan.Zero)
                {
                    continue;
                }

                var target = BuildKey(TokenRevocationKeys.NonAdminScoped(name[(separator + 1)..]));
                var existing = await db.StringGetAsync(target).ConfigureAwait(false);
                if (existing.IsNullOrEmpty ||
                    (long.TryParse(existing.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var existingAt) &&
                     long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var legacyAt) && legacyAt > existingAt))
                {
                    var targetTtl = await db.KeyTimeToLiveAsync(target).ConfigureAwait(false);
                    await db.StringSetAsync(target, value, targetTtl is { } t && t > remaining ? t : remaining).ConfigureAwait(false);
                }

                await db.KeyDeleteAsync(key).ConfigureAwait(false);
                converted++;
            }
        }

        // A replica of the old version may still write such keys, so only a scan that found none sets the marker.
        if (converted == 0)
        {
            await db.StringSetAsync(LegacyConversionDoneKey, "1", ConversionMarkerLifetime).ConfigureAwait(false);
        }

        return converted;
    }

    public async ValueTask<bool> IsRevokedAsync(ClaimsPrincipal principal, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);

        if (_local.IsRevoked(principal))
        {
            return true;
        }

        var keys = TokenRevocationKeys.GetLookupKeys(principal);
        if (keys.Count == 0)
        {
            return false;
        }

        var issuedAt = TokenRevocationKeys.GetIssuedAt(principal);
        var lookupFailure = await SettleLegacyConversionAsync(ct).ConfigureAwait(false);
        var lookupFailed = lookupFailure is not null;
        try
        {
            var db = _multiplexer.GetDatabase();
            ct.ThrowIfCancellationRequested();

            // Review R4-2: individual GETs (pipelined) instead of one MGET, because the keys may live in different
            // hash slots of a Redis Cluster, where a multi-key command fails with CROSSSLOT.
            var lookups = new Task<RedisValue>[keys.Count];
            for (int i = 0; i < keys.Count; i++)
            {
                lookups[i] = db.StringGetAsync((RedisKey)BuildKey(keys[i]));
            }

            foreach (var lookup in lookups)
            {
                RedisValue value;
                try
                {
                    value = await lookup.ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // One failing key must not hide a revocation that another lookup already returned.
                    _logger.LogWarning(ex, "Token revocation lookup of a single key in Redis failed.");
                    lookupFailed = true;
                    lookupFailure ??= ex;
                    continue;
                }

                if (value.IsNullOrEmpty)
                {
                    continue;
                }

                if (!long.TryParse(value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var revokedAtMs))
                {
                    // Unreadable entry: treat as revoked (fail-closed for an explicit revocation marker).
                    return true;
                }

                if (TokenRevocationKeys.IsCovered(issuedAt, DateTimeOffset.FromUnixTimeMilliseconds(revokedAtMs)))
                {
                    return true;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Token revocation lookup in Redis failed; only locally known revocations are enforced.");
            lookupFailed = true;
            lookupFailure = ex;
        }

        if (lookupFailed)
        {
            return HandleLookupFailure(issuedAt, lookupFailure);
        }

        return false;
    }

    /// <summary>
    /// SR-L-10 / DT-A-13: no revocation was found locally or remotely but the remote lookup was incomplete. The request is always
    /// denied (every environment) unless the token is younger than the grace window.
    /// </summary>
    private bool HandleLookupFailure(DateTimeOffset? issuedAt, Exception? failure)
    {
        if (issuedAt is { } iat && _grace > TimeSpan.Zero)
        {
            var age = _timeProvider.GetUtcNow() - iat;
            if (age >= TimeSpan.FromMinutes(-1) && age <= _grace)
            {
                // Younger than the grace window: it cannot have been revoked on another node before the outage began.
                RecordRedisFailure("lookup_grace");
                return false;
            }
        }

        RecordRedisFailure("lookup_fail_closed");
        throw new TokenRevocationUnavailableException("The token revocation status could not be determined.", failure);
    }

    public async Task RevokeAsync(string subjectOrJti, DateTimeOffset until, CancellationToken ct = default)
    {
        var key = TokenRevocationKeys.Normalize(subjectOrJti);
        var now = _timeProvider.GetUtcNow();
        _local.Revoke(key, now, until);

        var ttl = until - now;
        if (ttl <= TimeSpan.Zero)
        {
            return;
        }

        ct.ThrowIfCancellationRequested();
        var db = _multiplexer.GetDatabase();
        var value = now.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
        // INF-10: keep the latest revocation time and the longest retention (mirrors the in-memory layer); a later,
        // shorter revocation must not shorten the TTL of an earlier, longer one.
        await db.ScriptEvaluateAsync(
            KeepLongestRevocationScript,
            [(RedisKey)BuildKey(key)],
            [(RedisValue)value, (RedisValue)((long)ttl.TotalMilliseconds).ToString(CultureInfo.InvariantCulture)]).ConfigureAwait(false);

        try
        {
            var sub = _multiplexer.GetSubscriber();
            var payload = $"{key}|{now.ToUnixTimeMilliseconds()}|{until.ToUnixTimeMilliseconds()}";
            await sub.PublishAsync(RedisChannel.Literal(_prefix + "events:revoked"), (RedisValue)payload).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to publish token revocation event to Redis cluster.");
        }
    }

    internal const string KeepLongestRevocationScript = @"
local cur = redis.call('GET', KEYS[1])
local val = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
if cur then
  local c = tonumber(cur)
  if c and c > val then val = c end
  local p = redis.call('PTTL', KEYS[1])
  if p > ttl then ttl = p end
end
redis.call('SET', KEYS[1], string.format('%.0f', val), 'PX', string.format('%.0f', ttl))
return 1";
}
