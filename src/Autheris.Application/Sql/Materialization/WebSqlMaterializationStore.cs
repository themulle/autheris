namespace Autheris.Application.Sql.Materialization;

using System;
using System.Collections.Generic;
using Autheris.Application.Sql.ResultCache;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed class WebSqlMaterializedEntry
{
    public required string MaterializationId { get; init; }
    public required string TenantId { get; init; }
    public required string UserSid { get; init; }
    public required string PrincipalCacheKey { get; init; }
    public required string SourceStatementDigest { get; init; }
    public required string DataSourceName { get; init; }
    public required IReadOnlyList<TableIdentifier> AccessedTables { get; init; }
    public required ResultCacheEpochSnapshot EpochSnapshot { get; init; }
    public required IReadOnlyList<MaterializedColumnInfo> Columns { get; init; }
    public required IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows { get; init; }
    public required TableMetadata StagingMetadata { get; init; }
    public required long EstimatedBytes { get; init; }
    public required bool Truncated { get; init; }
    public required DateTimeOffset CreatedAt { get; init; }
    public required DateTimeOffset AbsoluteExpiresAt { get; init; }
    public required TimeSpan IdleTtl { get; init; }
    public DateTimeOffset LastAccessedAt { get; set; }

    public DateTimeOffset EffectiveExpiresAt
    {
        get
        {
            var idle = LastAccessedAt + IdleTtl;
            return idle < AbsoluteExpiresAt ? idle : AbsoluteExpiresAt;
        }
    }
}

/// <summary>
/// Thread-safe, node-local in-memory LRU store for governed WebSQL materializations.
/// Enforces idle + absolute TTL, per-user copy caps, global memory caps, and maintains a bounded
/// owner-scoped tombstone table so callers receive coarse <c>ttl | evicted | governance_changed</c>
/// reasons while foreign callers always receive <c>unavailable</c>.
/// </summary>
public sealed class WebSqlMaterializationStore
{
    public const int DefaultMaxTombstones = 2048;

    private readonly record struct TombstoneEntry((string Tenant, string Sid, string Id) Key, string Reason);

    private readonly object _gate = new();
    private readonly Dictionary<string, LinkedListNode<WebSqlMaterializedEntry>> _byId = new(StringComparer.Ordinal);
    private readonly LinkedList<WebSqlMaterializedEntry> _lru = new();
    private readonly Dictionary<(string Tenant, string Sid), LinkedList<string>> _userOrders = new();
    private readonly Dictionary<(string Tenant, string Sid, string Id), LinkedListNode<TombstoneEntry>> _tombstones = new();
    private readonly LinkedList<TombstoneEntry> _tombstoneLru = new();
    private readonly int _maxTombstones;
    private readonly TimeProvider _time;
    private long _totalBytes;

    public WebSqlMaterializationStore(TimeProvider? timeProvider = null, int maxTombstones = DefaultMaxTombstones)
    {
        _time = timeProvider ?? TimeProvider.System;
        _maxTombstones = Math.Max(64, maxTombstones);
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _byId.Count;
            }
        }
    }

    public long TotalBytes
    {
        get
        {
            lock (_gate)
            {
                return _totalBytes;
            }
        }
    }

    internal int TombstoneCount
    {
        get
        {
            lock (_gate)
            {
                return _tombstones.Count;
            }
        }
    }

    internal int TombstoneOrderCount
    {
        get
        {
            lock (_gate)
            {
                return _tombstoneLru.Count;
            }
        }
    }

    public void Put(WebSqlMaterializedEntry entry, int maxCopiesPerUser, long maxTotalBytes)
    {
        ArgumentNullException.ThrowIfNull(entry);
        int userCap = Math.Max(1, maxCopiesPerUser);
        long totalCap = Math.Max(entry.EstimatedBytes, maxTotalBytes);

        lock (_gate)
        {
            var now = _time.GetUtcNow();
            PurgeExpiredLocked(now);

            var userKey = (entry.TenantId, entry.UserSid);
            if (!_userOrders.TryGetValue(userKey, out var userList))
            {
                userList = new LinkedList<string>();
                _userOrders[userKey] = userList;
            }

            while (userList.Count >= userCap && userList.Last is { } oldestUserIdNode)
            {
                string evictId = oldestUserIdNode.Value;
                if (_byId.TryGetValue(evictId, out var evictNode))
                {
                    RemoveLocked(evictNode, WebSqlMaterializationExpiredReasons.Evicted);
                }
                else
                {
                    userList.RemoveLast();
                }
            }

            while (_totalBytes + entry.EstimatedBytes > totalCap && _lru.Last is { } oldestGlobal)
            {
                RemoveLocked(oldestGlobal, WebSqlMaterializationExpiredReasons.Evicted);
            }

            if (_byId.TryGetValue(entry.MaterializationId, out var existing))
            {
                RemoveLocked(existing, null);
            }

            // Re-register userList in case eviction emptied it and RemoveLocked removed userKey.
            _userOrders[userKey] = userList;

            var node = _lru.AddFirst(entry);
            _byId[entry.MaterializationId] = node;
            userList.AddFirst(entry.MaterializationId);
            _totalBytes += entry.EstimatedBytes;

            var tombstoneKey = (entry.TenantId, entry.UserSid, entry.MaterializationId);
            if (_tombstones.Remove(tombstoneKey, out var existingTombstone))
            {
                _tombstoneLru.Remove(existingTombstone);
            }
        }
    }

    public bool TryGet(
        string materializationId,
        TenantId tenantId,
        string userSid,
        out WebSqlMaterializedEntry? entry,
        out string? expiredReason)
    {
        entry = null;
        expiredReason = null;

        lock (_gate)
        {
            var now = _time.GetUtcNow();
            if (_byId.TryGetValue(materializationId, out var node))
            {
                var found = node.Value;
                if (!string.Equals(found.TenantId, tenantId.Value, StringComparison.Ordinal) ||
                    !string.Equals(found.UserSid, userSid, StringComparison.Ordinal))
                {
                    // Foreign identity or tenant: never reveal entry existence or state.
                    expiredReason = WebSqlMaterializationExpiredReasons.Unavailable;
                    return false;
                }

                if (now >= found.EffectiveExpiresAt)
                {
                    RemoveLocked(node, WebSqlMaterializationExpiredReasons.Ttl);
                    expiredReason = WebSqlMaterializationExpiredReasons.Ttl;
                    return false;
                }

                found.LastAccessedAt = now;
                _lru.Remove(node);
                _lru.AddFirst(node);
                TouchUserOrderLocked((found.TenantId, found.UserSid), found.MaterializationId);

                entry = found;
                return true;
            }

            if (_tombstones.TryGetValue((tenantId.Value, userSid, materializationId), out var tombstoneNode))
            {
                expiredReason = tombstoneNode.Value.Reason;
                return false;
            }

            expiredReason = WebSqlMaterializationExpiredReasons.Unavailable;
            return false;
        }
    }

    public void InvalidateForGovernance(string materializationId, TenantId tenantId, string userSid)
    {
        lock (_gate)
        {
            if (_byId.TryGetValue(materializationId, out var node))
            {
                var found = node.Value;
                if (string.Equals(found.TenantId, tenantId.Value, StringComparison.Ordinal) &&
                    string.Equals(found.UserSid, userSid, StringComparison.Ordinal))
                {
                    RemoveLocked(node, WebSqlMaterializationExpiredReasons.GovernanceChanged);
                }
            }
            else
            {
                RecordTombstoneLocked(tenantId.Value, userSid, materializationId, WebSqlMaterializationExpiredReasons.GovernanceChanged);
            }
        }
    }

    private void PurgeExpiredLocked(DateTimeOffset now)
    {
        var current = _lru.Last;
        while (current is not null)
        {
            var prev = current.Previous;
            if (now >= current.Value.EffectiveExpiresAt)
            {
                RemoveLocked(current, WebSqlMaterializationExpiredReasons.Ttl);
            }

            current = prev;
        }
    }

    private void RemoveLocked(LinkedListNode<WebSqlMaterializedEntry> node, string? tombstoneReason)
    {
        var item = node.Value;
        _lru.Remove(node);
        _byId.Remove(item.MaterializationId);
        _totalBytes = Math.Max(0, _totalBytes - item.EstimatedBytes);

        var userKey = (item.TenantId, item.UserSid);
        if (_userOrders.TryGetValue(userKey, out var userList))
        {
            userList.Remove(item.MaterializationId);
            if (userList.Count == 0)
            {
                _userOrders.Remove(userKey);
            }
        }

        if (!string.IsNullOrEmpty(tombstoneReason))
        {
            RecordTombstoneLocked(item.TenantId, item.UserSid, item.MaterializationId, tombstoneReason);
        }
    }

    private void TouchUserOrderLocked((string Tenant, string Sid) userKey, string materializationId)
    {
        if (_userOrders.TryGetValue(userKey, out var userList))
        {
            userList.Remove(materializationId);
            userList.AddFirst(materializationId);
        }
    }

    private void RecordTombstoneLocked(string tenantId, string userSid, string materializationId, string reason)
    {
        var key = (tenantId, userSid, materializationId);
        if (_tombstones.TryGetValue(key, out var existingNode))
        {
            _tombstoneLru.Remove(existingNode);
        }

        while (_tombstones.Count >= _maxTombstones && _tombstoneLru.Last is { } oldest)
        {
            _tombstones.Remove(oldest.Value.Key);
            _tombstoneLru.RemoveLast();
        }

        _tombstones[key] = _tombstoneLru.AddFirst(new TombstoneEntry(key, reason));
    }
}
