namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Thread-safe in-memory session store retained for potential future stateful MCP session support.
/// NOTE: <see cref="McpSessionStore"/> is NOT registered in DI and is NOT used at runtime because the MCP HTTP
/// transport (<c>GatewayMcpServer</c>) is stateless and authenticates each request independently.
/// Remote cluster-state operations (<see cref="Autheris.Application.State.IDistributedClusterStateProvider"/>)
/// are never awaited synchronously or inside locks: writes and removals are serialized per session in the
/// background with removal tombstones/sequence numbers so a delayed write cannot resurrect a removed session.
/// Cross-node SSE subscriptions are disposed when a session ends.
/// </summary>
public sealed class McpSessionStore : IMcpSessionStore
{
    private readonly ConcurrentDictionary<string, McpSessionContext> _sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, SessionRemoteState> _remoteStates = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Func<string, string, Task>> _sseSenders = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, IAsyncDisposable> _sseSubscriptions = new(StringComparer.Ordinal);
    private readonly ILogger<McpSessionStore> _logger;
    private readonly Autheris.Application.State.IDistributedClusterStateProvider? _clusterState;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _groupTtl;

    public McpSessionStore(
        ILogger<McpSessionStore> logger,
        Autheris.Application.State.IDistributedClusterStateProvider? clusterState = null,
        TimeProvider? timeProvider = null,
        Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>? options = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _clusterState = clusterState;
        _timeProvider = timeProvider ?? TimeProvider.System;
        var configuredTtl = options?.Value.Authentication.GroupCacheTtlMinutes;
        var ttlMinutes = configuredTtl is >= 1 and <= 60 ? configuredTtl.Value : 5;
        _groupTtl = TimeSpan.FromMinutes(ttlMinutes);
    }

    internal const int MaxAllowedSessions = 10000;

    // Design limit per principal when stateful MCP sessions are enabled (not enforced at runtime while stateless).
    internal const int MaxSessionsPerPrincipal = 20;
    private static readonly TimeSpan DefaultSessionTtl = TimeSpan.FromHours(1);
    private readonly object _createLock = new();

    private SessionRemoteState GetOrAddRemoteState(string sessionId) =>
        _remoteStates.GetOrAdd(sessionId, static _ => new SessionRemoteState());

    public McpSessionContext CreateSession(
        string servicePrincipalId,
        string? userSid,
        IReadOnlyList<string>? roles = null,
        IReadOnlyList<string>? groupSids = null,
        string? clientIp = null,
        bool isReadOnly = false,
        IReadOnlyDictionary<string, string>? additionalClaims = null,
        DateTimeOffset? groupsExpireAt = null,
        bool groupsDegraded = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePrincipalId);

        var now = _timeProvider.GetUtcNow();
        var boundedGroupsExpireAt = BoundGroupsExpireAt(now, groupSids, groupsExpireAt);
        var ownerKey = GetOwnerKey(servicePrincipalId, userSid);
        McpSessionContext session;
        string sessionId;
        SessionRemoteState? remoteState = null;
        long persistSequence = 0;

        lock (_createLock)
        {
            // Cleanup expired sessions if store is getting large (L-2)
            if (_sessions.Count >= MaxAllowedSessions)
            {
                PurgeExpired(now);

                if (_sessions.Count >= MaxAllowedSessions)
                {
                    _logger.LogWarning("Maximum active MCP sessions limit ({Max}) reached. Rejecting session creation.", MaxAllowedSessions);
                    throw new McpSessionLimitExceededException($"Maximum active MCP sessions limit ({MaxAllowedSessions}) reached. Please retry later.");
                }
            }

            // Per-principal session limit when stateful MCP sessions are enabled (expired sessions are purged first).
            if (CountActiveSessionsForOwner(ownerKey, now) >= MaxSessionsPerPrincipal)
            {
                var safeOwnerKeyForLog = ownerKey.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning("MCP session limit per principal ({Max}) reached for {PrincipalId}. Rejecting session creation.", MaxSessionsPerPrincipal, safeOwnerKeyForLog);
                throw new McpSessionLimitExceededException($"Maximum active MCP sessions per principal ({MaxSessionsPerPrincipal}) reached. Close unused sessions or retry later.");
            }

            sessionId = Guid.NewGuid().ToString("N");
            session = new McpSessionContext(
                sessionId,
                servicePrincipalId,
                now,
                now,
                userSid,
                roles,
                groupSids,
                clientIp,
                isReadOnly,
                additionalClaims,
                boundedGroupsExpireAt,
                groupsDegraded,
                IsAppOnly: string.IsNullOrWhiteSpace(userSid));
            _sessions[sessionId] = session;

            if (_clusterState != null)
            {
                remoteState = GetOrAddRemoteState(sessionId);
                lock (remoteState.SyncRoot)
                {
                    if (!remoteState.IsRemovedLocked)
                    {
                        persistSequence = remoteState.AdvanceSequenceLocked();
                    }
                }
            }
        }

        if (remoteState != null && persistSequence > 0)
        {
            PersistInBackground(sessionId, session, remoteState, persistSequence);
        }

        var safeCreatedSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        var safeCreatedSpn = servicePrincipalId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        var safeCreatedUserSid = (userSid ?? "none").Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
        _logger.LogInformation("Created new MCP session {SessionId} for principal {PrincipalId} (UserSid: {UserSid}).",
            safeCreatedSessionId, safeCreatedSpn, safeCreatedUserSid);

        return session;
    }

    /// <summary>Local lookup only (no blocking remote read); sessions of other nodes are found by <see cref="GetSessionAsync"/>.</summary>
    public McpSessionContext? GetSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || !_sessions.TryGetValue(sessionId, out _))
        {
            return null;
        }

        return Touch(sessionId);
    }

    public async ValueTask<McpSessionContext?> GetSessionAsync(string sessionId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return null;
        if (!_sessions.TryGetValue(sessionId, out _))
        {
            if (_clusterState == null)
            {
                return null;
            }

            if (_remoteStates.TryGetValue(sessionId, out var existingState) && existingState.IsRemoved)
            {
                return null;
            }

            McpSessionContext? remoteSession = null;
            try
            {
                remoteSession = await _clusterState.GetAsync<McpSessionContext>($"mcp:session:{sessionId}", ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var safeGetSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning(ex, "Failed to retrieve remote MCP session {SessionId} from cluster state.", safeGetSessionId);
            }

            if (remoteSession == null)
            {
                return null;
            }

            var remoteState = GetOrAddRemoteState(sessionId);
            lock (remoteState.SyncRoot)
            {
                if (remoteState.IsRemovedLocked)
                {
                    return null;
                }

                _sessions.TryAdd(sessionId, remoteSession);
            }
        }

        return Touch(sessionId);
    }

    internal McpSessionContext? Touch(string sessionId, Action? beforeTryUpdate = null, Action? beforePersist = null)
    {
        var now = _timeProvider.GetUtcNow();
        while (_sessions.TryGetValue(sessionId, out var current))
        {
            if (now - current.LastActiveAt > DefaultSessionTtl)
            {
                RemoveSession(sessionId);
                var safeTouchSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning("MCP session {SessionId} expired due to inactivity (TTL: {Ttl}).", safeTouchSessionId, DefaultSessionTtl);
                return null;
            }

            var updated = current with { LastActiveAt = now };
            beforeTryUpdate?.Invoke();

            var state = GetOrAddRemoteState(sessionId);
            McpSessionContext? result = null;
            long persistSequence = 0;
            lock (state.SyncRoot)
            {
                if (state.IsRemovedLocked)
                {
                    return null;
                }

                if (_sessions.TryUpdate(sessionId, updated, current))
                {
                    result = updated;
                    if (_clusterState != null)
                    {
                        persistSequence = state.AdvanceSequenceLocked();
                    }
                }
            }

            if (result != null)
            {
                beforePersist?.Invoke();
                if (_clusterState != null && persistSequence > 0)
                {
                    PersistInBackground(sessionId, result, state, persistSequence);
                }

                return result;
            }
        }

        return null;
    }

    /// <summary>
    /// Best-effort write to the cluster state without blocking the caller (and never inside a lock).
    /// Serialized per session and gated by sequence/tombstone state so an earlier create/touch cannot
    /// resurrect a session after <see cref="RemoveSession"/> has started or completed.
    /// </summary>
    private void PersistInBackground(string sessionId, McpSessionContext session, SessionRemoteState state, long sequence)
    {
        if (_clusterState == null || !state.ShouldPersist(sequence))
        {
            return;
        }

        state.BeginRemoteOperation();
        _ = PersistAsync(sessionId, session, state, sequence);
    }

    private async Task PersistAsync(string sessionId, McpSessionContext session, SessionRemoteState state, long sequence)
    {
        try
        {
            await state.RemoteGate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (!state.ShouldPersist(sequence))
                {
                    return;
                }

                await _clusterState!.SetAsync($"mcp:session:{sessionId}", session, DefaultSessionTtl).ConfigureAwait(false);
            }
            finally
            {
                state.RemoteGate.Release();
            }
        }
        catch (Exception ex)
        {
            var safePersistSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogWarning(ex, "Failed to persist MCP session {SessionId} in cluster state.", safePersistSessionId);
        }
        finally
        {
            state.EndRemoteOperation();
        }
    }

    public McpSessionContext? RefreshPrincipalContext(
        string sessionId,
        IReadOnlyList<string> roles,
        IReadOnlyList<string> groupSids,
        string? clientIp = null,
        DateTimeOffset? groupsExpireAt = null,
        bool? groupsDegraded = null)
    {
        ArgumentNullException.ThrowIfNull(roles);
        ArgumentNullException.ThrowIfNull(groupSids);

        if (string.IsNullOrWhiteSpace(sessionId)) return null;

        var now = _timeProvider.GetUtcNow();
        var boundedGroupsExpireAt = BoundGroupsExpireAt(now, groupSids, groupsExpireAt);
        while (_sessions.TryGetValue(sessionId, out var current))
        {
            var updated = current with
            {
                Roles = roles,
                GroupSids = groupSids,
                ClientIp = string.IsNullOrWhiteSpace(clientIp) ? current.ClientIp : clientIp,
                GroupsExpireAt = boundedGroupsExpireAt ?? current.GroupsExpireAt,
                GroupsDegraded = groupsDegraded ?? current.GroupsDegraded
            };

            var state = GetOrAddRemoteState(sessionId);
            McpSessionContext? result = null;
            long persistSequence = 0;
            lock (state.SyncRoot)
            {
                if (state.IsRemovedLocked)
                {
                    return null;
                }

                if (_sessions.TryUpdate(sessionId, updated, current))
                {
                    result = updated;
                    if (_clusterState != null)
                    {
                        persistSequence = state.AdvanceSequenceLocked();
                    }
                }
            }

            if (result != null)
            {
                if (_clusterState != null && persistSequence > 0)
                {
                    PersistInBackground(sessionId, result, state, persistSequence);
                }

                return result;
            }
        }

        return null;
    }

    private DateTimeOffset? BoundGroupsExpireAt(DateTimeOffset now, IReadOnlyList<string>? groupSids, DateTimeOffset? explicitExpiry)
    {
        var maxExpiry = now.Add(_groupTtl);
        if (explicitExpiry is { } expiry)
        {
            return expiry > maxExpiry ? maxExpiry : expiry;
        }

        return groupSids is { Count: > 0 } ? maxExpiry : null;
    }

    internal int Count => _sessions.Count;

    private static string GetOwnerKey(string servicePrincipalId, string? userSid)
        => string.IsNullOrWhiteSpace(userSid) ? $"sp:{servicePrincipalId}" : $"user:{userSid}";

    private int CountActiveSessionsForOwner(string ownerKey, DateTimeOffset now)
    {
        var count = 0;
        foreach (var kvp in _sessions)
        {
            var s = kvp.Value;
            if (!string.Equals(GetOwnerKey(s.ServicePrincipalId, s.UserSid), ownerKey, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (now - s.LastActiveAt > DefaultSessionTtl)
            {
                RemoveSession(kvp.Key);
                continue;
            }

            count++;
        }

        return count;
    }

    private void PurgeExpired(DateTimeOffset now)
    {
        foreach (var kvp in _sessions)
        {
            if (now - kvp.Value.LastActiveAt > DefaultSessionTtl)
            {
                RemoveSession(kvp.Key);
            }
        }

        PruneRemoteStates(now, forceIdleRemoved: _clusterState == null);
    }

    private void PruneRemoteStates(DateTimeOffset now, bool forceIdleRemoved)
    {
        foreach (var kvp in _remoteStates)
        {
            if (kvp.Value.CanEvict(now, DefaultSessionTtl, forceIdleRemoved))
            {
                _remoteStates.TryRemove(new KeyValuePair<string, SessionRemoteState>(kvp.Key, kvp.Value));
            }
        }
    }

    public bool RemoveSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return false;

        var now = _timeProvider.GetUtcNow();
        var state = GetOrAddRemoteState(sessionId);
        bool removed;
        lock (state.SyncRoot)
        {
            state.MarkRemovedLocked(now);
            _sseSenders.TryRemove(sessionId, out _);
            removed = _sessions.TryRemove(sessionId, out _);
        }

        // Non-blocking remote cleanup (cross-node SSE subscription + serialized cluster-state removal),
        // safe to invoke even while _createLock is held.
        _sseSubscriptions.TryRemove(sessionId, out var subscription);
        if (_clusterState != null || subscription != null)
        {
            state.BeginRemoteOperation();
            _ = CleanupRemoteAsync(sessionId, subscription, state);
        }

        if (_remoteStates.Count > MaxAllowedSessions * 2)
        {
            PruneRemoteStates(now, forceIdleRemoved: _clusterState == null);
        }

        if (removed)
        {
            var safeRemoveSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogInformation("Terminated MCP session {SessionId}.", safeRemoveSessionId);
        }
        return removed;
    }

    private async Task CleanupRemoteAsync(string sessionId, IAsyncDisposable? subscription, SessionRemoteState state)
    {
        try
        {
            if (subscription != null)
            {
                await subscription.DisposeAsync().ConfigureAwait(false);
            }

            if (_clusterState != null)
            {
                await state.RemoteGate.WaitAsync().ConfigureAwait(false);
                try
                {
                    await _clusterState.RemoveAsync($"mcp:session:{sessionId}").ConfigureAwait(false);
                }
                finally
                {
                    state.RemoteGate.Release();
                }
            }
        }
        catch (Exception ex)
        {
            var safeCleanupSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
            _logger.LogDebug(ex, "Failed to clean up cluster state of MCP session {SessionId}.", safeCleanupSessionId);
        }
        finally
        {
            state.EndRemoteOperation();
        }
    }

    private sealed class SessionRemoteState
    {
        private SemaphoreSlim? _remoteGate;
        private long _sequence;
        private bool _removed;
        private DateTimeOffset? _removedAt;
        private int _activeOperations;

        public object SyncRoot { get; } = new();

        public bool IsRemovedLocked => _removed;

        public bool IsRemoved
        {
            get
            {
                lock (SyncRoot)
                {
                    return _removed;
                }
            }
        }

        public SemaphoreSlim RemoteGate => LazyInitializer.EnsureInitialized(ref _remoteGate, static () => new SemaphoreSlim(1, 1));

        public long AdvanceSequenceLocked() => ++_sequence;

        public void MarkRemovedLocked(DateTimeOffset removedAt)
        {
            _removed = true;
            _removedAt = removedAt;
            _sequence++;
        }

        public bool ShouldPersist(long sequence)
        {
            lock (SyncRoot)
            {
                return !_removed && _sequence == sequence;
            }
        }

        public void BeginRemoteOperation() => Interlocked.Increment(ref _activeOperations);

        public void EndRemoteOperation() => Interlocked.Decrement(ref _activeOperations);

        public bool CanEvict(DateTimeOffset now, TimeSpan ttl, bool forceIdleRemoved)
        {
            lock (SyncRoot)
            {
                if (!_removed || Volatile.Read(ref _activeOperations) != 0)
                {
                    return false;
                }

                return forceIdleRemoved || (_removedAt is { } removedAt && now - removedAt > ttl);
            }
        }
    }

    internal int SseSubscriptionCount => _sseSubscriptions.Count;

    public void RegisterSseSender(string sessionId, Func<string, string, Task> sendEventAsync)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(sendEventAsync);

        if (!_sessions.ContainsKey(sessionId))
        {
            return;
        }

        _sseSenders[sessionId] = sendEventAsync;
        if (!_sessions.ContainsKey(sessionId))
        {
            _sseSenders.TryRemove(new System.Collections.Generic.KeyValuePair<string, Func<string, string, Task>>(sessionId, sendEventAsync));
            return;
        }

        // K-K14: Subscribe to cross-node SSE broadcast events for this session
        if (_clusterState != null)
        {
            try
            {
                var subscription = _clusterState.SubscribeAsync<McpSsePayload>($"mcp:sse:{sessionId}", async payload =>
                {
                    if (_sseSenders.TryGetValue(payload.SessionId, out var localSender))
                    {
                        try
                        {
                            await localSender(payload.EventType, payload.EventData).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            var safePayloadSessionId = (payload.SessionId ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            _logger.LogDebug(ex, "Failed to dispatch routed cross-node SSE event to MCP session {SessionId}.", safePayloadSessionId);
                        }
                    }
                });

                while (true)
                {
                    if (!_sessions.ContainsKey(sessionId))
                    {
                        _sseSenders.TryRemove(new System.Collections.Generic.KeyValuePair<string, Func<string, string, Task>>(sessionId, sendEventAsync));
                        _ = subscription.DisposeAsync().AsTask();
                        return;
                    }

                    if (_sseSubscriptions.TryAdd(sessionId, subscription))
                    {
                        break;
                    }

                    if (_sseSubscriptions.TryGetValue(sessionId, out var previous) &&
                        _sseSubscriptions.TryUpdate(sessionId, subscription, previous))
                    {
                        _ = previous.DisposeAsync().AsTask();
                        break;
                    }
                }

                if (!_sessions.ContainsKey(sessionId))
                {
                    _sseSenders.TryRemove(new System.Collections.Generic.KeyValuePair<string, Func<string, string, Task>>(sessionId, sendEventAsync));
                    if (_sseSubscriptions.TryRemove(new System.Collections.Generic.KeyValuePair<string, IAsyncDisposable>(sessionId, subscription)))
                    {
                        _ = subscription.DisposeAsync().AsTask();
                    }
                }
            }
            catch (Exception ex)
            {
                var safeSubSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning(ex, "Failed to subscribe to cross-node SSE events for MCP session {SessionId}.", safeSubSessionId);
            }
        }
    }

    public async Task<bool> SendEventAsync(string sessionId, string eventType, string eventData)
    {
        if (string.IsNullOrWhiteSpace(sessionId)) return false;
        if (_sseSenders.TryGetValue(sessionId, out var sender))
        {
            try
            {
                await sender(eventType, eventData).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex)
            {
                var safeSendSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogDebug(ex, "Failed to dispatch SSE event to MCP session {SessionId}.", safeSendSessionId);
                _sseSenders.TryRemove(sessionId, out _);
                return false;
            }
        }

        // K-K14: Cross-node SSE routing
        if (_clusterState != null)
        {
            try
            {
                await _clusterState.PublishEventAsync($"mcp:sse:{sessionId}", new McpSsePayload(sessionId, eventType, eventData)).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex)
            {
                var safePubSessionId = sessionId.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                _logger.LogWarning(ex, "Failed to publish cross-node SSE event for MCP session {SessionId}.", safePubSessionId);
            }
        }

        return false;
    }
}

public sealed record McpSsePayload(string SessionId, string EventType, string EventData);
