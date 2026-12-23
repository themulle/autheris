namespace Autheris.Application.Streaming.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Runtime.Cluster;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.Security;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// turns the CDC event stream into durable webhook outbox rows. For every event and every matching subscription the
/// event is authorised as the subscription creator's principal snapshot against the CURRENT policies (<see cref="IStreamRlsPolicyEnforcer"/>:
/// consent, row filter, column masking) and only the masked result is enqueued. The raw event never reaches the
/// outbox or the logs. Network delivery is not done here (see <see cref="WebhookDeliveryHostedService"/>); the channel is at-most-once, so
/// this service only enqueues. Authorisation failures drop the event silently (no reason text above Debug level).
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.Partitioned, "Partitions CDC webhook re-authorization across live replicas via rendezvous hashing over cluster_nodes, with the two highest-ranked live replicas enqueuing and outbox deduplication absorbing the duplicate.")]
public sealed class CdcWebhookDeliveryService : BackgroundService
{
    private const string Topic = "cdc_all";

    // CDC subscriptions have no per-subscription attempt budget; the documented default of a configured webhook applies.
    private static readonly int DefaultMaxAttempts = new WebhookSubscription().EffectiveMaxAttempts;

    private static readonly Counter<long> DroppedCounter = GatewayDiagnostics.Meter.CreateCounter<long>(
        "autheris_cdc_webhook_dropped_total", description: "CDC webhook candidates dropped before enqueue, by reason");

    private static readonly Counter<long> EnqueuedCounter = GatewayDiagnostics.Meter.CreateCounter<long>(
        "autheris_cdc_webhook_enqueued_total", description: "CDC webhook outbox rows enqueued");

    private readonly ICdcEventChannel _channel;
    private readonly ICloudEventSubscriptionStore _store;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ICloudEventTransformer _transformer;
    private readonly IWebhookOutbox _outbox;
    private readonly IAuditWriter _audit;
    private readonly IOptionsMonitor<CdcWebhooksOptions> _options;
    private readonly IOptions<GatewayOptions> _gatewayOptions;
    private readonly TimeProvider _time;
    private readonly ILogger<CdcWebhookDeliveryService> _logger;
    private readonly CdcStreamCompatFeed? _compatFeed;
    private readonly ClusterPeerState? _peerState;

    private volatile CacheEntry? _subscriptionCache;
    private readonly ConcurrentDictionary<string, IdentityVerdictCacheEntry> _identityVerdictCache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AuditBatch> _batches = new(StringComparer.Ordinal);
    private readonly object _batchGate = new();

    public CdcWebhookDeliveryService(
        ICdcEventChannel channel,
        ICloudEventSubscriptionStore store,
        IServiceScopeFactory scopeFactory,
        ICloudEventTransformer transformer,
        IWebhookOutbox outbox,
        IAuditWriter audit,
        IOptionsMonitor<CdcWebhooksOptions> options,
        IOptions<GatewayOptions> gatewayOptions,
        TimeProvider time,
        ILogger<CdcWebhookDeliveryService> logger,
        CdcStreamCompatFeed? compatFeed = null,
        ClusterPeerState? peerState = null)
    {
        _compatFeed = compatFeed;
        _peerState = peerState;
        _channel = channel;
        _store = store;
        _scopeFactory = scopeFactory;
        _transformer = transformer;
        _outbox = outbox;
        _audit = audit;
        _options = options;
        _gatewayOptions = gatewayOptions;
        _time = time;
        _logger = logger;
    }

    private const int MaxCachedCreatorVerdicts = 4096;

    private sealed record CacheEntry(DateTimeOffset ExpiresAt, IReadOnlyList<CloudEventWebhookSubscription> Subscriptions);
    private sealed record IdentityVerdictCacheEntry(DateTimeOffset ExpiresAt, IReadOnlyList<string> Groups, IReadOnlyList<string> Roles);

    private sealed class AuditBatch
    {
        public string? ActorSid;
        public int Enqueued;
        public int Deduped;
        public int DroppedDenied;
        public int DroppedBounds;
        public int DroppedStepUp;
        public DateTimeOffset From;
        public DateTimeOffset To;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var flusher = FlushLoopAsync(stoppingToken);
        // I1 compatibility feed (D-A13): MSSQL-tracked tables come from the durable stream, everything else from the channel.
        var compat = _compatFeed is null ? Task.CompletedTask : _compatFeed.RunAsync(ProcessStreamEventAsync, stoppingToken);
        try
        {
            await ConsumeLoopAsync(stoppingToken).ConfigureAwait(false);
        }
        finally
        {
            await flusher.ConfigureAwait(false);
            await compat.ConfigureAwait(false);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await FlushAuditAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task ConsumeLoopAsync(CancellationToken ct)
    {
        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await foreach (var cdcEvent in _channel.SubscribeAsync(Topic, ct).ConfigureAwait(false))
                {
                    failures = 0;
                    await ProcessEventAsync(cdcEvent, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                // Type only: messages of channel/storage exceptions can carry sensitive details.
                _logger.LogError("CDC webhook subscription to the event channel failed ({ErrorType}); resubscribing.", ex.GetType().Name);
            }

            failures++;
            var seconds = Math.Min(30d, Math.Pow(2, Math.Min(failures, 5)));
            var delay = TimeSpan.FromSeconds(Math.Max(1d, seconds * (0.5 + (Random.Shared.NextDouble() * 0.5))));
            try
            {
                await Task.Delay(delay, _time, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private async Task FlushLoopAsync(CancellationToken ct)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, _options.CurrentValue.AuditBatchSeconds)), _time);
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    await FlushAuditAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogError("CDC webhook audit batch flush failed ({ErrorType}).", ex.GetType().Name);
                }

                // Picks up a changed interval (options monitor) for the next tick.
                timer.Period = TimeSpan.FromSeconds(Math.Max(1, _options.CurrentValue.AuditBatchSeconds));
            }
        }
        catch (OperationCanceledException)
        {
            // Shutdown: StopAsync performs the final flush.
        }
    }

    /// <summary>Processes one event of the durable stream; its opaque stream event id is used as the CloudEvent id (D-A10).</summary>
    internal Task ProcessStreamEventAsync(CdcEvent cdcEvent, CancellationToken ct) => ProcessEventAsync(cdcEvent, fromStream: true, ct);

    /// <summary>Processes one event: never throws for per-event failures (the stream must keep flowing).</summary>
    internal Task ProcessEventAsync(CdcEvent cdcEvent, CancellationToken ct) => ProcessEventAsync(cdcEvent, fromStream: false, ct);

    private async Task ProcessEventAsync(CdcEvent cdcEvent, bool fromStream, CancellationToken ct)
    {
        try
        {
            await ProcessCoreAsync(cdcEvent, fromStream, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Drop("error");
            _logger.LogError("CDC webhook event processing failed ({ErrorType}).", ex.GetType().Name);
        }
    }

    private async Task ProcessCoreAsync(CdcEvent cdcEvent, bool fromStream, CancellationToken ct)
    {
        var options = _options.CurrentValue;
        var webhooks = _gatewayOptions.Value.Webhooks;
        var subscriptions = await GetSubscriptionsAsync(cdcEvent, options, ct).ConfigureAwait(false);
        if (subscriptions.Count == 0)
        {
            return;
        }

        // #2011 H-1: channel events reach every replica, so each one keeps only the subscriptions it owns. Durable-stream events
        // (compatibility feed) are consumed by the single replica holding the compat lease, so that replica serves all of them.
        var ownedSubscriptions = fromStream ? subscriptions : OwnedSubscriptions(subscriptions);
        if (ownedSubscriptions.Count == 0)
        {
            return;
        }

        // A webhook cannot answer a step-up challenge: events of step-up tables never reach a subscription, whoever created it. The
        // table is classified per event before any principal, policy or payload work, so a table that becomes a step-up table stops
        // emitting with its next event.
        if (await IsStepUpBlockedAsync(cdcEvent, ct).ConfigureAwait(false))
        {
            foreach (var subscription in ownedSubscriptions)
            {
                Drop("step_up");
                Record(subscription, static b => b.DroppedStepUp++);
            }

            return;
        }

        foreach (var subscription in ownedSubscriptions)
        {
            try
            {
                await EvaluateSubscriptionAsync(cdcEvent, fromStream, subscription, options, webhooks, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Drop("subscription_error");
                _logger.LogError("CDC webhook subscription evaluation failed ({ErrorType}).", ex.GetType().Name);
            }
        }
    }

    // Two owners: a replica that died stays in the membership list until its heartbeat is stale, and nobody else would enqueue for its
    // subscriptions meanwhile. Both owners enqueue; the outbox deduplicates by the deterministic event id.
    private const int SubscriptionOwnerCount = 2;

    private IReadOnlyList<CloudEventWebhookSubscription> OwnedSubscriptions(IReadOnlyList<CloudEventWebhookSubscription> subscriptions)
    {
        var localNodeId = _peerState?.LocalNodeId;
        var liveNodeIds = _peerState?.LiveNodeIds ?? [];
        return subscriptions
            .Where(s => ClusterRendezvousPartitioner.IsAmongOwners(s.Id, localNodeId, liveNodeIds, SubscriptionOwnerCount))
            .ToList();
    }

    private async ValueTask<bool> IsStepUpBlockedAsync(CdcEvent cdcEvent, CancellationToken ct)
    {
        if (!HitLStepUpStreamFilter.IsEnabled(_gatewayOptions.Value))
        {
            return false;
        }

        await using var scope = _scopeFactory.CreateAsyncScope();
        return await HitLStepUpStreamFilter.IsBlockedAsync(
            scope.ServiceProvider.GetService<IHitLStepUpEnforcer>(), cdcEvent.Table, _logger, ct).ConfigureAwait(false);
    }

    private async Task EvaluateSubscriptionAsync(
        CdcEvent cdcEvent,
        bool fromStream,
        CloudEventWebhookSubscription subscription,
        CdcWebhooksOptions options,
        WebhooksOptions webhooks,
        CancellationToken ct)
    {
        // History replay (initial sync, snapshot re-reads): a subscription only receives changes that happened after its creation.
        if (subscription.CreatedAt is { } createdAt && cdcEvent.Timestamp < createdAt)
        {
            Drop("before_subscription");
            return;
        }

        var denial = CdcSubscriptionPrincipal.Evaluate(subscription, _time, options, out var principal);
        if (principal is null)
        {
            Drop(denial == CdcSnapshotDenial.Expired ? "snapshot_expired" : "no_snapshot");
            Record(subscription, b => b.DroppedDenied++);
            return;
        }

        StreamSecurityDecision decision;
        await using (var scope = _scopeFactory.CreateAsyncScope())
        {
            scope.ServiceProvider.GetService<Autheris.Application.DataSources.IIngressTransportContext>()
                ?.Set(Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Rest);

            var (alive, resolvedPrincipal) = await ResolveLivePrincipalAsync(
                subscription, scope.ServiceProvider, options, principal, ct).ConfigureAwait(false);
            if (!alive || resolvedPrincipal is null)
            {
                Record(subscription, b => b.DroppedDenied++);
                return;
            }

            var enforcer = scope.ServiceProvider.GetRequiredService<IStreamRlsPolicyEnforcer>();
            decision = await enforcer.EvaluateAndMaskAsync(cdcEvent, resolvedPrincipal, ct).ConfigureAwait(false);
        }

        if (!decision.IsAllowed || decision.MaskedPayload is not { Count: > 0 })
        {
            Drop(decision.IsTransportDenied ? "transport_denied" : "denied");
            Record(subscription, b => b.DroppedDenied++);
            return;
        }

        var envelope = _transformer.Transform(cdcEvent, decision.MaskedPayload) with { Id = fromStream ? cdcEvent.EventId : CdcWebhookEventId.From(cdcEvent) };

        WebhookOutboxMessage message;
        try
        {
            message = CloudEventOutboxMessageFactory.Create(
                subscription, envelope, _time.GetUtcNow(), DefaultMaxAttempts, webhooks.EffectiveMaxPayloadBytes);
        }
        catch (WebhookOutboxBoundsException)
        {
            Drop("bounds");
            Record(subscription, b => b.DroppedBounds++);
            return;
        }

        bool inserted;
        try
        {
            inserted = await _outbox.EnqueueAsync(message, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // At-most-once at channel level: the event is lost for this subscription. Type only.
            Drop("enqueue_failed");
            _logger.LogError("CDC webhook enqueue failed ({ErrorType}).", ex.GetType().Name);
            return;
        }

        if (inserted)
        {
            EnqueuedCounter.Add(1);
        }

        Record(subscription, b =>
        {
            if (inserted)
            {
                b.Enqueued++;
            }
            else
            {
                b.Deduped++;
            }
        });
    }

    private async ValueTask<(bool Allowed, ClaimsPrincipal? Principal)> ResolveLivePrincipalAsync(
        CloudEventWebhookSubscription subscription,
        IServiceProvider serviceProvider,
        CdcWebhooksOptions options,
        ClaimsPrincipal snapshotPrincipal,
        CancellationToken ct)
    {
        var identityStore = serviceProvider.GetService<Autheris.Domain.Interfaces.IIdentityStoreRepository>();
        if (identityStore == null || string.IsNullOrWhiteSpace(subscription.CreatedBySid))
        {
            return (true, snapshotPrincipal);
        }

        var ttlSeconds = Math.Max(0, options.CreatorGroupCacheSeconds);
        var now = _time.GetUtcNow();
        var cacheKey = subscription.CreatedBySid;
        if (ttlSeconds > 0 && _identityVerdictCache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > now)
        {
            return (true, CdcSubscriptionPrincipal.BuildPrincipal(subscription, cached.Groups, cached.Roles, _time, options));
        }

        var realmRegistry = serviceProvider.GetService<Autheris.Application.Identity.IIdentityRealmRegistry>();
        var roleResolver = serviceProvider.GetService<Autheris.Application.Identity.IRoleResolver>();
        var realmsById = new Dictionary<string, Autheris.Domain.Identity.IdentityRealm>(StringComparer.OrdinalIgnoreCase);
        var candidateRealms = new List<string> { "default" };
        if (realmRegistry != null)
        {
            foreach (var r in realmRegistry.GetAllRealms())
            {
                realmsById.TryAdd(r.RealmId, r);
                candidateRealms.Add(r.RealmId);
            }
        }

        Autheris.Domain.Identity.ScimUser? activeUser = null;
        string? activeRealm = null;

        try
        {
            foreach (var realm in candidateRealms.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (await identityStore.IsSubjectLockedAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false))
                {
                    Drop("subject_locked");
                    return (false, null);
                }

                var user = await identityStore.GetUserAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false)
                    ?? await identityStore.GetUserByObjectSidAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false);
                if (user != null)
                {
                    if (!string.IsNullOrWhiteSpace(user.Id) &&
                        !string.Equals(user.Id, subscription.CreatedBySid, StringComparison.Ordinal) &&
                        await identityStore.IsSubjectLockedAsync(realm, user.Id, ct).ConfigureAwait(false))
                    {
                        Drop("subject_locked");
                        return (false, null);
                    }

                    if (!user.Active)
                    {
                        Drop("subject_inactive");
                        return (false, null);
                    }

                    if (activeUser is null)
                    {
                        activeUser = user;
                        activeRealm = realm;
                    }
                }
            }

            if (activeUser is null || activeRealm is null)
            {
                Drop("subject_unknown");
                return (false, null);
            }

            var userKey = string.IsNullOrWhiteSpace(activeUser.UserKey) ? subscription.CreatedBySid : activeUser.UserKey;
            realmsById.TryGetValue(activeRealm, out var activeRealmObj);
            var liveGroups = await ResolveCreatorGroupsAsync(
                activeRealm, activeRealmObj, userKey, identityStore, ct).ConfigureAwait(false);
            if (liveGroups is null)
            {
                Drop("groups_unresolved");
                return (false, null);
            }

            IReadOnlyList<string> liveRoles;
            if (roleResolver is not null && activeRealmObj is not null)
            {
                var resolvedIdentity = new Autheris.Domain.Identity.ResolvedIdentity(
                    userKey,
                    activeUser.ResolvedUserPrincipalName,
                    activeUser.DisplayName,
                    activeUser.Email,
                    activeRealm,
                    []);

                var roleResolution = await roleResolver.ResolveAsync(resolvedIdentity, activeRealmObj, ct).ConfigureAwait(false);

                if (roleResolution is null || roleResolution.IsDegraded)
                {
                    Drop("roles_unresolved");
                    return (false, null);
                }

                liveRoles = roleResolution.Roles.Where(static r => !string.IsNullOrWhiteSpace(r)).ToArray();
            }
            else
            {
                // Live identity resolution never preserves frozen snapshot roles. Without a role resolver, or when the creator's
                // realm is not a configured realm (no provider can contribute roles), the delivery principal gets no roles
                // (least privilege) instead of the delivery being dropped.
                liveRoles = Array.Empty<string>();
            }

            if (ttlSeconds > 0)
            {
                CacheCreatorVerdict(cacheKey, now, ttlSeconds, liveGroups, liveRoles);
            }

            return (true, CdcSubscriptionPrincipal.BuildPrincipal(subscription, liveGroups, liveRoles, _time, options));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "CDC creator live identity lookup failed; dropping event fail-closed ({ErrorType}).",
                ex.GetType().Name);
            Drop("identity_store_unavailable");
            return (false, null);
        }
    }

    private void CacheCreatorVerdict(
        string cacheKey,
        DateTimeOffset now,
        int ttlSeconds,
        IReadOnlyList<string> liveGroups,
        IReadOnlyList<string> liveRoles)
    {
        if (_identityVerdictCache.Count >= MaxCachedCreatorVerdicts)
        {
            foreach (var (k, v) in _identityVerdictCache)
            {
                if (v.ExpiresAt <= now)
                {
                    _identityVerdictCache.TryRemove(k, out _);
                }
            }

            if (_identityVerdictCache.Count >= MaxCachedCreatorVerdicts)
            {
                _identityVerdictCache.Clear();
            }
        }

        _identityVerdictCache[cacheKey] = new IdentityVerdictCacheEntry(now.AddSeconds(ttlSeconds), liveGroups, liveRoles);
    }

    private static async ValueTask<IReadOnlyList<string>?> ResolveCreatorGroupsAsync(
        string realmId,
        Autheris.Domain.Identity.IdentityRealm? realm,
        string userKey,
        Autheris.Domain.Interfaces.IIdentityStoreRepository identityStore,
        CancellationToken ct)
    {
        var effective = await identityStore.GetEffectiveGroupSidsForUserAsync(
            realmId, userKey, maxDepth: 16, ct: ct).ConfigureAwait(false);
        if (effective is null)
        {
            // Unimplemented test fake: never fall back to frozen snapshot groups.
            return Array.Empty<string>();
        }

        if (effective.MaxDepthExceeded || effective.HasNonCanonicalSid ||
            !TryProjectCreatorGroups(effective, realm, realmId, out var projected))
        {
            return null;
        }

        return projected.ToArray();
    }

    private static bool TryProjectCreatorGroups(
        Autheris.Domain.Interfaces.EffectiveScimGroupsResult effective,
        Autheris.Domain.Identity.IdentityRealm? realm,
        string realmId,
        out HashSet<string> result)
    {
        result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (realm is not null)
        {
            if (SidFormat.UsesWorkforceAdSids(realm.Kind))
            {
                foreach (var rawSid in effective.GroupObjectSids)
                {
                    if (!SidFormat.IsGroupSid(rawSid)
                        || (SidFormat.IsEntraCloudSid(rawSid) && !SidFormat.HasTenantBoundEntraIssuers(realm))
                        || (SidFormat.IsRealmGroupKey(rawSid) && !SidFormat.MatchesRealmGroupKey(rawSid, realm.Id)))
                    {
                        return false;
                    }

                    result.Add(rawSid);
                }

                return true;
            }

            foreach (var rawSid in effective.GroupObjectSids)
            {
                if (SidFormat.IsCanonical(rawSid) || !SidFormat.MatchesRealmGroupKey(rawSid, realm.Id))
                {
                    return false;
                }

                result.Add(rawSid);
            }

            if (effective.GroupIds is not null)
            {
                foreach (var groupId in effective.GroupIds)
                {
                    if (string.IsNullOrWhiteSpace(groupId))
                    {
                        return false;
                    }

                    result.Add(SidFormat.FormatRealmGroupKey(realm.Id, groupId));
                }
            }

            return true;
        }

        foreach (var raw in effective.GroupObjectSids)
        {
            if (!SidFormat.IsValidGroupIdentifierForRealm(raw, null, realmId))
            {
                return false;
            }

            result.Add(raw);
        }

        if (effective.GroupIds is not null)
        {
            foreach (var groupId in effective.GroupIds)
            {
                if (!SidFormat.TryFormatRealmGroupKey(realmId, groupId, out var qualified))
                {
                    return false;
                }

                result.Add(qualified);
            }
        }

        return true;
    }

    private async ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> GetSubscriptionsAsync(
        CdcEvent cdcEvent, CdcWebhooksOptions options, CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        var entry = _subscriptionCache;
        if (entry is null || entry.ExpiresAt <= now)
        {
            // All subscriptions are cached (not per table), then matched in memory.
            var all = await _store.ListSubscriptionsAsync(ct).ConfigureAwait(false);
            entry = new CacheEntry(now.AddSeconds(options.SubscriptionCacheSeconds), all);
            _subscriptionCache = entry;
        }

        return entry.Subscriptions
            .Where(s => CloudEventSubscriptionMatcher.Matches(s, cdcEvent.Table, cdcEvent.Operation))
            .ToList();
    }

    private void Drop(string reason)
    {
        DroppedCounter.Add(1, new KeyValuePair<string, object?>("reason", reason));
        // Reason code only: never the enforcer's reason text, never event content.
        _logger.LogDebug("CDC webhook candidate dropped ({Reason}).", reason);
    }

    private void Record(CloudEventWebhookSubscription subscription, Action<AuditBatch> update)
    {
        var now = _time.GetUtcNow();
        lock (_batchGate)
        {
            if (!_batches.TryGetValue(subscription.Id, out var batch))
            {
                batch = new AuditBatch { From = now, ActorSid = subscription.CreatedBySid };
                _batches[subscription.Id] = batch;
            }

            batch.To = now;
            update(batch);
        }
    }

    /// <summary>Writes one Tier-B audit event per subscription with activity since the last flush. Details never contain event content.</summary>
    internal async Task FlushAuditAsync(CancellationToken ct)
    {
        List<(string SubscriptionId, AuditBatch Batch)> pending;
        lock (_batchGate)
        {
            pending = _batches.Select(kv => (kv.Key, kv.Value)).ToList();
            _batches.Clear();
        }

        foreach (var (subscriptionId, batch) in pending)
        {
            var details = JsonSerializer.Serialize(new
            {
                subscriptionId,
                enqueued = batch.Enqueued,
                deduped = batch.Deduped,
                droppedDenied = batch.DroppedDenied,
                droppedBounds = batch.DroppedBounds,
                droppedStepUp = batch.DroppedStepUp,
                from = batch.From,
                to = batch.To
            });

            await _audit.RecordBestEffortAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.CdcWebhookDeliveryBatch,
                ActorSid = new Sid(batch.ActorSid ?? string.Empty),
                Decision = batch.Enqueued == 0 && batch.Deduped == 0 && (batch.DroppedDenied > 0 || batch.DroppedBounds > 0 || batch.DroppedStepUp > 0) ? "DENY" : "ALLOW",
                DetailsJson = details,
                OccurredAt = _time.GetUtcNow()
            }, ct).ConfigureAwait(false);
        }
    }
}
