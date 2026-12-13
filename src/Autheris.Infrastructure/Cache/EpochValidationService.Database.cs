using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;

namespace Autheris.Infrastructure.Cache;

/// <summary>Reconciliation of the Redis-validated epochs with the committed policy epochs in the governance database.</summary>
public sealed partial class EpochValidationService
{
    // The database policy epochs are the source of truth; Redis only accelerates. Per table, the last database epoch this node applied
    // (row id and epoch). A committed epoch whose Redis bump was lost (the writer died after the commit) is applied by every replica's
    // database reconciliation, so the bound does not depend on the writer.
    private readonly ConcurrentDictionary<string, string> _appliedDatabaseEpochs = new(StringComparer.OrdinalIgnoreCase);

    // Set while database reconciliation is enabled: cached decisions are only confirmed while the last successful reconciliation is
    // younger than this age (otherwise a lost revocation could stay invisible for the cache lifetime).
    private TimeSpan? _databaseReconcileMaxAge;
    private long _lastDatabaseReconcileUtcTicks;

    /// <summary>
    /// Turns on the database freshness guard: until <see cref="RecordDatabaseReconcile"/> reports a reconciliation younger than
    /// <paramref name="maxAge"/>, no cached decision is confirmed (fail closed).
    /// </summary>
    internal void EnableDatabaseReconciliation(TimeSpan maxAge)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxAge, TimeSpan.Zero);
        _databaseReconcileMaxAge = maxAge;
    }

    /// <summary>Records a completed reconciliation against the database snapshot read at <paramref name="readAt"/>.</summary>
    internal void RecordDatabaseReconcile(DateTimeOffset readAt) =>
        Interlocked.Exchange(ref _lastDatabaseReconcileUtcTicks, readAt.UtcTicks);

    private bool IsDatabaseReconcileStale()
    {
        if (_databaseReconcileMaxAge is not { } maxAge)
        {
            return false;
        }

        var last = Interlocked.Read(ref _lastDatabaseReconcileUtcTicks);
        return last == 0 || _time.GetUtcNow().UtcTicks - last > maxAge.Ticks;
    }

    /// <summary>
    /// Applies committed database policy epochs. A table whose epoch this node has not applied yet is invalidated locally and, unless
    /// another replica already did so for the same epoch, its Redis epoch is bumped. That replaces a post-commit Redis bump lost with
    /// a crashed writer. A bump that fails stays pending (the table fails closed on this node until Redis confirms it).
    /// </summary>
    /// <returns>The number of tables invalidated.</returns>
    internal async Task<int> ApplyDatabaseEpochsAsync(IReadOnlyList<PolicyEpochStamp> stamps, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(stamps);
        EnsureSubscribed();
        var applied = 0;
        foreach (var stamp in stamps)
        {
            ct.ThrowIfCancellationRequested();
            var key = stamp.Table.ToString().ToLowerInvariant();
            var token = string.Concat(stamp.TableId, ":", stamp.Epoch.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (_appliedDatabaseEpochs.TryGetValue(key, out var known) && string.Equals(known, token, StringComparison.Ordinal))
            {
                continue;
            }

            await ApplyDatabaseEpochAsync(key, token).ConfigureAwait(false);
            _appliedDatabaseEpochs[key] = token;
            applied++;
        }

        return applied;
    }

    private async Task ApplyDatabaseEpochAsync(string key, string token)
    {
        _microCache.TryRemove(key, out _);
        var markerKey = (RedisKey)$"{_redisPrefix}epoch-db:{key}";
        var bumpRedis = _multiplexer != null && !await IsDatabaseEpochMarkedAsync(markerKey, token, key).ConfigureAwait(false);
        if (bumpRedis)
        {
            // Same order as a local revoke: the floor is taken before the local bump, and the table stays stale on this node until Redis
            // confirms the bump.
            RaiseEpochFloor(key);
            _pendingRedisBumps[key] = Interlocked.Increment(ref _pendingBumpGeneration);
        }

        _epochs.AddOrUpdate(key, 2, (_, current) => current + 1);
        _lastEpochRefresh[key] = _time.GetUtcNow();
        _invalidationLog.Append(key);
        if (!bumpRedis)
        {
            return;   // single node (the local epoch is authoritative) or another replica already moved Redis past this epoch
        }

        if (!_multiplexer!.IsConnected)
        {
            _logger?.LogWarning("Redis unavailable while applying the database policy epoch for {Table}; the bump stays pending (fail closed).", key);
            return;
        }

        await FlushPendingRedisBumpsAsync(waitForLock: true).ConfigureAwait(false);
        if (_pendingRedisBumps.ContainsKey(key))
        {
            return;
        }

        try
        {
            await _multiplexer.GetDatabase().StringSetAsync(markerKey, token, DatabaseEpochMarkerLifetime).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Without the marker another replica bumps once more: an extra invalidation, never a missed one.
            _logger?.LogDebug(ex, "Writing the applied database epoch marker for {Table} failed.", key);
        }
    }

    private async Task<bool> IsDatabaseEpochMarkedAsync(RedisKey markerKey, string token, string key)
    {
        if (_multiplexer is null || !_multiplexer.IsConnected)
        {
            return false;
        }

        try
        {
            var marker = await _multiplexer.GetDatabase().StringGetAsync(markerKey).ConfigureAwait(false);
            return marker.HasValue && string.Equals(marker.ToString(), token, StringComparison.Ordinal);
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Reading the applied database epoch marker for {Table} failed; bumping the Redis epoch.", key);
            return false;
        }
    }

    /// <summary>Lifetime of the per-table marker of the last database epoch applied to Redis (longer than the startup look-back).</summary>
    internal static readonly TimeSpan DatabaseEpochMarkerLifetime = TimeSpan.FromDays(2);
}
