#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using Autheris.Tests.Common;
namespace Autheris.Tests.Unit.Streaming;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed partial class CdcWebhookDeliveryServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 14, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");

    private sealed class FakeOutbox : IWebhookOutbox
    {
        public ConcurrentQueue<WebhookOutboxMessage> Rows { get; } = new();

        public Task<bool> EnqueueAsync(WebhookOutboxMessage message, CancellationToken ct = default)
        {
            if (Rows.Any(r => r.Source == message.Source && r.SubscriptionId == message.SubscriptionId && r.EventId == message.EventId))
            {
                return Task.FromResult(false);
            }

            Rows.Enqueue(message);
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<WebhookOutboxMessage>> ClaimBatchAsync(int limit, DateTimeOffset now, TimeSpan lease, string leaseOwner, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> CompleteAsync(string id, string leaseOwner, int statusCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RescheduleAsync(string id, string leaseOwner, DateTimeOffset nextAttemptAt, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> DeadLetterAsync(string id, string leaseOwner, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<int> DeferSubscriptionAsync(WebhookSubscriptionSource source, string subscriptionId, DateTimeOffset until, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<WebhookDeadLetter>> ListDeadLettersAsync(WebhookOwnerScope scope, int limit, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<long> CountPendingAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<int> PurgeAsync(DateTimeOffset deliveredBefore, DateTimeOffset deadBefore, CancellationToken ct = default) => throw new NotSupportedException();
    }

    /// <summary>Mimics the real enforcer's contract: tenant claim must match, a configurable deny set, and masks forbidden columns.</summary>
    private sealed class FakeEnforcer : IStreamRlsPolicyEnforcer
    {
        public bool Deny { get; set; }
        public HashSet<string> MaskedColumns { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<ClaimsPrincipal> Principals { get; } = [];
        public Func<Exception?>? Throw { get; set; }

        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default)
        {
            Principals.Add(subscriber);
            if (Throw?.Invoke() is { } ex)
            {
                throw ex;
            }

            var tenant = subscriber.FindFirst("tenant_id")?.Value;
            if (Deny || !string.Equals(tenant, cdcEvent.TenantId, StringComparison.OrdinalIgnoreCase))
            {
                return ValueTask.FromResult(StreamSecurityDecision.Denied("secret-reason-text"));
            }

            var row = (cdcEvent.After ?? cdcEvent.Before)!
                .Where(kv => !MaskedColumns.Contains(kv.Key))
                .ToDictionary(kv => kv.Key, kv => kv.Value);
            return ValueTask.FromResult(new StreamSecurityDecision(true, row));
        }
    }

    private sealed class FakeChannel : ICdcEventChannel
    {
        public Func<int, CancellationToken, IAsyncEnumerable<CdcEvent>>? OnSubscribe { get; set; }
        public int Subscriptions;

        public ValueTask PublishAsync(CdcEvent cdcEvent, CancellationToken ct = default) => ValueTask.CompletedTask;

        public IAsyncEnumerable<CdcEvent> SubscribeAsync(string topic, CancellationToken ct = default)
        {
            topic.ShouldBe("cdc_all");
            return OnSubscribe!(Interlocked.Increment(ref Subscriptions), ct);
        }
    }

    private sealed class Fixture
    {
        public FakeTimeProvider Time { get; } = new(Now);
        public FakeOutbox Outbox { get; } = new();
        public FakeEnforcer Enforcer { get; } = new();
        public IStreamRlsPolicyEnforcer? EnforcerOverride { get; set; }
        public IIdentityStoreRepository? IdentityStore { get; set; }
        public Autheris.Application.Identity.IIdentityRealmRegistry? RealmRegistry { get; set; }
        public FakeChannel Channel { get; } = new();
        public ICloudEventSubscriptionStore Store { get; set; } = new InMemoryCloudEventSubscriptionStore();
        public IAuditWriter Audit { get; } = Substitute.For<IAuditWriter>();
        public CdcWebhooksOptions Options { get; set; } = new() { Enabled = true, SubscriptionCacheSeconds = 5 };
        public GatewayOptions Gateway { get; set; } = new();
        public FakeStepUpEnforcer? StepUp { get; set; } = new();

        /// <summary>Registers the host's own HitL step-up services (instead of <see cref="StepUp"/>) with this metadata source.</summary>
        public Autheris.Application.Common.Interfaces.ITableMetadataRepository? HostStepUpMetadata { get; set; }
        public List<AuditLogEntry> AuditEntries { get; } = [];

        public Fixture()
        {
            Audit.RecordBestEffortAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>())
                .Returns(c =>
                {
                    AuditEntries.Add(c.Arg<AuditLogEntry>());
                    return Task.CompletedTask;
                });
        }

        public CdcWebhookDeliveryService CreateWith(Microsoft.Extensions.Logging.ILogger<CdcWebhookDeliveryService> logger) => Create(logger);

        public CdcWebhookDeliveryService Create(Microsoft.Extensions.Logging.ILogger<CdcWebhookDeliveryService>? logger = null)
        {
            var services = new ServiceCollection();
            services.AddScoped<IStreamRlsPolicyEnforcer>(_ => EnforcerOverride ?? Enforcer);
            if (HostStepUpMetadata is not null)
            {
                services.AddLogging();
                services.AddSingleton(Microsoft.Extensions.Options.Options.Create(Gateway));
                services.AddSingleton(HostStepUpMetadata);
                Autheris.Api.Extensions.DependencyInjection.GatewaySecurityServiceExtensions.TryAddHitLStepUpServices(services);
            }
            else if (StepUp is not null)
            {
                services.AddScoped<Autheris.Application.Security.IHitLStepUpEnforcer>(_ => StepUp);
            }

            if (IdentityStore is not null)
            {
                services.AddScoped(_ => IdentityStore);
            }

            if (RealmRegistry is not null)
            {
                services.AddScoped(_ => RealmRegistry);
            }

            var monitor = Substitute.For<IOptionsMonitor<CdcWebhooksOptions>>();
            monitor.CurrentValue.Returns(_ => Options);
            return new CdcWebhookDeliveryService(
                Channel, Store, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), new CloudEventTransformer(),
                Outbox, Audit, monitor, Microsoft.Extensions.Options.Options.Create(Gateway), Time, logger ?? NullLogger<CdcWebhookDeliveryService>.Instance);
        }

        public async Task<CloudEventWebhookSubscription> AddSubscription(
            string id = "sub-1", string tenant = "tenant-a", string filter = "*", string? sid = "S-1-5-21-CREATOR",
            DateTimeOffset? createdAt = null, bool snapshot = true)
        {
            var sub = new CloudEventWebhookSubscription(id, tenant, "https://example.test/h", filter, [], "enc:v1:x",
                CreatedBySid: snapshot ? sid : null,
                CreatedByGroupSids: snapshot ? ["G-1"] : null,
                CreatedByRoles: snapshot ? ["Analyst"] : null,
                CreatedAt: snapshot ? createdAt ?? Now : null);
            await Store.RegisterSubscriptionAsync(sub);
            return sub;
        }
    }

    private static CdcEvent Event(
        string tenant = "tenant-a", string eventId = "pg_orders_123", IReadOnlyDictionary<string, object?>? after = null) =>
        new(eventId, Orders, CdcOperation.Insert, tenant, null,
            after ?? new Dictionary<string, object?> { ["id"] = 7, ["name"] = "visible", ["ssn"] = "123-45-6789" }, Now);

    [Fact]
    public async Task Service_EnqueuesMaskedEnvelope_ForMatchingSubscription()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.MaskedColumns.Add("ssn");
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        row.Source.ShouldBe(WebhookSubscriptionSource.CloudEvent);
        row.SubscriptionId.ShouldBe("sub-1");
        row.OwnerTenantId.ShouldBe("tenant-a");
        row.EventTenantId.ShouldBe("tenant-a");
        row.PayloadJson.ShouldContain("visible");
        row.PayloadJson.ShouldNotContain("123-45-6789");
        row.EventType.ShouldBe("autheris.cdc.insert");
    }

    [Fact]
    public async Task Service_DropsEvent_WhenSubscriberLacksColumnPermission_NeverPersistsUnmaskedPayload()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.MaskedColumns.Add("ssn");
        f.Enforcer.MaskedColumns.Add("name");
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        foreach (var text in new[] { row.PayloadJson, row.EventId, row.EventSource, row.EventType, row.SubscriptionId })
        {
            text.ShouldNotContain("123-45-6789");
            text.ShouldNotContain("visible");
            text.ShouldNotContain("ssn");
        }
    }

    [Fact]
    public async Task Service_DropsEvent_WhenEnforcerDenies_AndNothingIsPersisted()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.Deny = true;

        await f.Create().ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_DropsEvent_WhenCreatorSnapshotMissing()
    {
        var f = new Fixture();
        await f.AddSubscription(snapshot: false);

        await f.Create().ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_DropsEvent_WhenSnapshotExpired()
    {
        var f = new Fixture();
        await f.AddSubscription(createdAt: Now.AddDays(-91));

        await f.Create().ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_EvaluatesAsCreatorSnapshot_WithTenantFromSubscription()
    {
        var f = new Fixture();
        await f.AddSubscription(sid: "S-1-5-21-CREATOR");

        await f.Create().ProcessEventAsync(Event(), default);

        var principal = f.Enforcer.Principals.ShouldHaveSingleItem();
        principal.GetUserSid()!.Value.Value.ShouldBe("S-1-5-21-CREATOR");
        principal.FindFirst("tenant_id")!.Value.ShouldBe("tenant-a");
    }

    [Fact]
    public async Task Service_UsesCurrentPolicy_RevokedCreator_StopsDelivery()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var service = f.Create();
        await service.ProcessEventAsync(Event(eventId: "e1"), default);

        f.Enforcer.Deny = true; // creator's access revoked after the subscription was created
        await service.ProcessEventAsync(Event(eventId: "e2"), default);

        f.Outbox.Rows.Select(r => r.EventId).Count().ShouldBe(1);
    }

    [Fact]
    public async Task Service_DoesNotDeliver_CrossTenantEvent()
    {
        var f = new Fixture();
        await f.AddSubscription(tenant: "tenant-a");

        await f.Create().ProcessEventAsync(Event(tenant: "tenant-b"), default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty(); // not even evaluated: the tenant-scoped lookup finds nothing
    }

    [Fact]
    public async Task Service_DoesNotDeliver_WhenStoreReturnsForeignTenantSubscription()
    {
        var f = new Fixture();
        var foreign = await f.AddSubscription(tenant: "tenant-a");
        var store = Substitute.For<ICloudEventSubscriptionStore>();
        store.ListSubscriptionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IReadOnlyList<CloudEventWebhookSubscription>>([foreign]));
        f.Store = store;

        await f.Create().ProcessEventAsync(Event(tenant: "tenant-b"), default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_SubscriptionCache_IsKeyedByTenant()
    {
        var f = new Fixture();
        await f.AddSubscription(id: "a", tenant: "tenant-a");
        await f.AddSubscription(id: "b", tenant: "tenant-b", sid: "S-B");
        var service = f.Create();

        await service.ProcessEventAsync(Event(tenant: "tenant-a", eventId: "e1"), default);
        await service.ProcessEventAsync(Event(tenant: "tenant-b", eventId: "e2"), default);

        f.Outbox.Rows.Select(r => (r.SubscriptionId, r.EventTenantId)).ShouldBe([("a", "tenant-a"), ("b", "tenant-b")], ignoreOrder: true);
    }

    [Fact]
    public async Task Service_SubscriptionCache_ExpiresAfterConfiguredSeconds()
    {
        var f = new Fixture();
        var service = f.Create();
        await service.ProcessEventAsync(Event(eventId: "e0"), default);
        await f.AddSubscription();

        await service.ProcessEventAsync(Event(eventId: "e1"), default);
        f.Outbox.Rows.ShouldBeEmpty(); // still cached as "no subscriptions"

        f.Time.Advance(TimeSpan.FromSeconds(6));
        await service.ProcessEventAsync(Event(eventId: "e2"), default);
        f.Outbox.Rows.ShouldHaveSingleItem();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Service_UntenantedEvent_IsNeverFannedOut(string? tenant)
    {
        var f = new Fixture();
        await f.AddSubscription();

        await f.Create().ProcessEventAsync(Event() with { TenantId = tenant }, default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_EnqueueTwiceSameEvent_StoresOnce()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);
        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Service_EventIdIsOpaque_NoPrimaryKeyValues()
    {
        var f = new Fixture();
        await f.AddSubscription();

        await f.Create().ProcessEventAsync(Event(eventId: "dbo_T_5_secret-pk"), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        row.EventId.ShouldStartWith("cdc-");
        row.EventId.Length.ShouldBeLessThanOrEqualTo(128);
        row.EventId.ShouldNotContain("secret-pk");
        row.PayloadJson.ShouldNotContain("secret-pk");
        row.PayloadJson.ShouldContain(row.EventId);
        CdcWebhookEventId.From(Event(eventId: "dbo_T_5_secret-pk")).ShouldBe(row.EventId); // deterministic
    }

    [Fact]
    public async Task Service_PayloadOverMax_IsDropped()
    {
        var f = new Fixture();
        f.Gateway = new GatewayOptions { Webhooks = new WebhooksOptions { MaxPayloadBytes = 1024 } };
        await f.AddSubscription();

        await f.Create().ProcessEventAsync(
            Event(after: new Dictionary<string, object?> { ["id"] = 1, ["blob"] = new string('x', 5000) }), default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_OverlongEventSource_IsDropped()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var longTable = new TableIdentifier("d", "s", new string('t', 600));

        await f.Create().ProcessEventAsync(Event() with { Table = longTable }, default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_UnauthorizedEvents_DroppedSilently_NoReasonTextInLogs()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.Deny = true;
        var logger = new CapturingLogger();
        var service = f.CreateWith(logger);

        await service.ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
        logger.Entries.Where(e => e.Level > Microsoft.Extensions.Logging.LogLevel.Debug).ShouldBeEmpty();
        logger.Entries.ShouldAllBe(e => !e.Message.Contains("secret-reason-text"));
    }

    [Fact]
    public async Task Service_EnforcerThrows_DropsEventWithoutCrashing_AndNextEventIsProcessed()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var first = true;
        f.Enforcer.Throw = () =>
        {
            var ex = first ? new InvalidOperationException("boom") : null;
            first = false;
            return ex;
        };
        var service = f.Create();

        await service.ProcessEventAsync(Event(eventId: "e1"), default);
        await service.ProcessEventAsync(Event(eventId: "e2"), default);

        f.Outbox.Rows.ShouldHaveSingleItem();
    }

    [Fact]
    public async Task Service_WritesTierBBatchAuditWithoutPayload()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.MaskedColumns.Add("ssn");
        var service = f.Create();
        await service.ProcessEventAsync(Event(eventId: "e1"), default);
        await service.ProcessEventAsync(Event(eventId: "e1"), default); // duplicate
        f.Enforcer.Deny = true;
        await service.ProcessEventAsync(Event(eventId: "e2"), default);
        f.AuditEntries.ShouldBeEmpty(); // aggregated, not per event

        await service.FlushAuditAsync(default);

        var entry = f.AuditEntries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.CdcWebhookDeliveryBatch);
        entry.TenantId.Value.ShouldBe("tenant-a");
        entry.ActorSid.Value.ShouldBe("S-1-5-21-CREATOR");
        entry.Decision.ShouldBe("ALLOW");
        using var details = JsonDocument.Parse(entry.DetailsJson);
        var root = details.RootElement;
        root.GetProperty("subscriptionId").GetString().ShouldBe("sub-1");
        root.GetProperty("enqueued").GetInt32().ShouldBe(1);
        root.GetProperty("deduped").GetInt32().ShouldBe(1);
        root.GetProperty("droppedDenied").GetInt32().ShouldBe(1);
        entry.DetailsJson.ShouldNotContain("visible");
        entry.DetailsJson.ShouldNotContain("123-45-6789");
        entry.DetailsJson.ShouldNotContain("orders");

        await service.FlushAuditAsync(default);
        f.AuditEntries.Count.ShouldBe(1); // counters were reset
    }

    [Fact]
    public async Task Service_ResubscribesAfterChannelFailure()
    {
        var f = new Fixture();
        await f.AddSubscription();
        var delivered = new TaskCompletionSource();
        f.Channel.OnSubscribe = (n, ct) => n == 1 ? Throwing(ct) : Single(Event(), ct);
        var service = f.Create();

        await service.StartAsync(default);
        // Each poll advances the fake clock past the subscription retry back-off.
        await WaitHelper.WaitUntil(
            () =>
            {
                f.Time.Advance(TimeSpan.FromSeconds(31));
                return !f.Outbox.Rows.IsEmpty;
            },
            WaitHelper.HangGuard,
            "the outbox never received a row");

        await service.StopAsync(default);
        f.Channel.Subscriptions.ShouldBeGreaterThanOrEqualTo(2);
        f.Outbox.Rows.ShouldHaveSingleItem();
        delivered.TrySetResult();

        static async IAsyncEnumerable<CdcEvent> Throwing([EnumeratorCancellation] CancellationToken ct)
        {
            await Task.Yield();
            throw new InvalidOperationException("channel failed");
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }

        async IAsyncEnumerable<CdcEvent> Single(CdcEvent e, [EnumeratorCancellation] CancellationToken ct)
        {
            yield return e;
            try
            {
                await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    [Fact]
    public async Task Service_FlushesAuditOnStop()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Channel.OnSubscribe = (_, ct) => Hold(ct);
        var service = f.Create();
        await service.StartAsync(default);
        await service.ProcessEventAsync(Event(), default);

        await service.StopAsync(default);

        f.AuditEntries.ShouldHaveSingleItem();

        static async IAsyncEnumerable<CdcEvent> Hold([EnumeratorCancellation] CancellationToken ct)
        {
            try
            {
                await Autheris.Tests.Common.Hang.UntilCancelledAsync(ct);
            }
            catch (OperationCanceledException)
            {
            }

            yield break;
        }
    }

    [Fact]
    public async Task Service_TenantComparison_IsOrdinal_NoCaseFolding()
    {
        var f = new Fixture();
        var sub = await f.AddSubscription(tenant: "tenant-a");
        var store = Substitute.For<ICloudEventSubscriptionStore>();
        store.ListSubscriptionsAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IReadOnlyList<CloudEventWebhookSubscription>>([sub]));
        f.Store = store;

        await f.Create().ProcessEventAsync(Event(tenant: "TENANT-A"), default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_Cache_IsBounded_ExpiredEntriesAreEvicted()
    {
        var f = new Fixture();
        var service = f.Create();
        for (var i = 0; i < 1500; i++)
        {
            await service.ProcessEventAsync(Event(tenant: "tenant-" + i), default);
            if (i % 100 == 0)
            {
                f.Time.Advance(TimeSpan.FromSeconds(6));
            }
        }

        service.CachedTenantCount.ShouldBeLessThanOrEqualTo(1024);
    }

    [Fact]
    public async Task Service_SkipsEvents_OlderThanTheSubscription_HistoryReplay()
    {
        var f = new Fixture();
        await f.AddSubscription();

        await f.Create().ProcessEventAsync(Event() with { Timestamp = Now.AddMinutes(-1) }, default);

        f.Outbox.Rows.ShouldBeEmpty();
        f.Enforcer.Principals.ShouldBeEmpty();
    }

    [Fact]
    public async Task Service_ExpiredSnapshot_UsesDistinctDropReason()
    {
        var reasons = new List<string>();
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (inst, l) =>
        {
            if (inst.Name == "autheris_cdc_webhook_dropped_total")
            {
                l.EnableMeasurementEvents(inst);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            foreach (var t in tags)
            {
                if (t.Key == "reason")
                {
                    lock (reasons) { reasons.Add((string)t.Value!); }
                }
            }
        });
        listener.Start();
        var f = new Fixture();
        await f.AddSubscription(id: "expired", createdAt: Now.AddDays(-91));
        await f.AddSubscription(id: "missing", snapshot: false);

        await f.Create().ProcessEventAsync(Event(), default);

        lock (reasons)
        {
            reasons.ShouldContain("snapshot_expired");
            reasons.ShouldContain("no_snapshot");
        }
    }

    [Fact]
    public async Task Service_AuditDecision_IsDeny_WhenEverythingWasDenied()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.Enforcer.Deny = true;
        var service = f.Create();

        await service.ProcessEventAsync(Event(), default);
        await service.FlushAuditAsync(default);

        f.AuditEntries.ShouldHaveSingleItem().Decision.ShouldBe("DENY");
    }

    [Fact]
    public async Task RealEnforcer_MasksColumnPerCatalogRule_InPayloadJson()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.EnforcerOverride = RealEnforcer(withConsent: true, f.Time);

        await f.Create().ProcessEventAsync(Event(), default);

        var row = f.Outbox.Rows.ShouldHaveSingleItem();
        row.PayloadJson.ShouldNotContain("123-45-6789");
        row.PayloadJson.ShouldContain("visible");
    }

    [Fact]
    public async Task RealEnforcer_DeniesWhenCreatorConsentMissing()
    {
        var f = new Fixture();
        await f.AddSubscription();
        f.EnforcerOverride = RealEnforcer(withConsent: false, f.Time);

        await f.Create().ProcessEventAsync(Event(), default);

        f.Outbox.Rows.ShouldBeEmpty();
    }

    private static IStreamRlsPolicyEnforcer RealEnforcer(bool withConsent, TimeProvider time)
    {
        var metadataRepo = Substitute.For<ITableMetadataRepository>();
        metadataRepo.GetTableMetadataAsync(Orders, Arg.Any<CancellationToken>()).Returns(Task.FromResult<TableMetadata?>(new TableMetadata
        {
            Identifier = Orders,
            Table = new Table { SourceName = Orders.Domain, SchemaName = Orders.Schema, TableName = Orders.TableName },
            Columns = [new TableColumn { ColumnName = "id" }, new TableColumn { ColumnName = "name" }, new TableColumn { ColumnName = "ssn" }],
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["ssn"] = new MaskingRule { RuleType = "REDACT" } }
        }));
        var consentRepo = Substitute.For<IConsentRepository>();
        IReadOnlyList<Consent> consents = withConsent
            ?
            [
                new Consent
                {
                    TableIdentifier = Orders, Effect = ConsentEffect.Allow, GranteeType = GranteeType.User,
                    GranteeSid = new Sid("S-1-5-21-CREATOR"), TenantId = new TenantId("tenant-a"),
                    ValidFrom = Now.AddDays(-1), ValidTo = Now.AddDays(30),
                    ColumnRules =
                    [
                        new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "name", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "ssn", AccessLevel = ColumnAccessLevel.Mask }
                    ]
                }
            ]
            : [];
        consentRepo.GetActiveConsentsForSubjectsAsync(
                Arg.Any<IEnumerable<Sid>>(), Arg.Any<TableIdentifier>(), Arg.Any<DateTimeOffset>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(consents));
        var policy = Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll();

        var epoch = new Autheris.Infrastructure.Cache.EpochValidationService();
        var cache = new Autheris.Infrastructure.Cache.ConsentCacheService(
            new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions()),
            epoch, new Autheris.Infrastructure.Messaging.InProcessChannelEventBus());
        var masking = new Autheris.Application.Services.ColumnMaskingProvider(Options.Create(new GatewayOptions
        {
            DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "Test-Vault-Key" }
        }));
        return Autheris.Tests.Unit.TestDoubles.StreamRlsPolicyEnforcerTestFactory.Create(
            policy, metadataRepo, masking, epoch, consentRepo,
            new Autheris.Application.Services.ConsentResolutionService(timeProvider: time), cache, time: time);
    }

    private sealed class CapturingLogger : Microsoft.Extensions.Logging.ILogger<CdcWebhookDeliveryService>
    {
        public List<(Microsoft.Extensions.Logging.LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Drops_events_for_locked_inactive_and_foreign_realm_subjects()
    {
        var partnerRealm = new Autheris.Domain.Identity.IdentityRealm("partner-realm", Autheris.Domain.Identity.IdentityRealmKind.EntraWorkforce, Autheris.Domain.Identity.TenantBindingSpecification.Fixed(new TenantId("tenant-a")));
        var lockedDefault = new Fixture
        {
            IdentityStore = Autheris.Tests.Unit.Security.NullFake.Create<IIdentityStoreRepository>((method, args) =>
                method.Name == nameof(IIdentityStoreRepository.IsSubjectLockedAsync) && (string?)args?[1] == "default" ? Task.FromResult(true) : Autheris.Tests.Unit.Security.NullFake.UseDefault)
        };
        await lockedDefault.AddSubscription(sid: "S-1-5-21-LOCKED");
        await lockedDefault.Create().ProcessEventAsync(Event(), default);
        lockedDefault.Outbox.Rows.ShouldBeEmpty();

        var inactiveUser = new Autheris.Domain.Identity.ScimUser("S-1-5-21-INACTIVE", "ext-1", "inactive@example.com", "Inactive", "inactive@example.com", false, null, Now, Now, ObjectSid: "S-1-5-21-INACTIVE");
        var inactiveDefault = new Fixture
        {
            IdentityStore = Autheris.Tests.Unit.Security.NullFake.Create<IIdentityStoreRepository>((method, args) =>
                method.Name == nameof(IIdentityStoreRepository.GetUserAsync) && (string?)args?[1] == "default" ? Task.FromResult<Autheris.Domain.Identity.ScimUser?>(inactiveUser) : Autheris.Tests.Unit.Security.NullFake.UseDefault)
        };
        await inactiveDefault.AddSubscription(sid: "S-1-5-21-INACTIVE");
        await inactiveDefault.Create().ProcessEventAsync(Event(), default);
        inactiveDefault.Outbox.Rows.ShouldBeEmpty();

        var lockedForeignRealm = new Fixture
        {
            RealmRegistry = new Autheris.Tests.Unit.Security.FakeIdentityRealmRegistry([partnerRealm]),
            IdentityStore = Autheris.Tests.Unit.Security.NullFake.Create<IIdentityStoreRepository>((method, args) =>
                method.Name == nameof(IIdentityStoreRepository.IsSubjectLockedAsync) && (string?)args?[1] == "partner-realm" ? Task.FromResult(true) : Autheris.Tests.Unit.Security.NullFake.UseDefault)
        };
        await lockedForeignRealm.AddSubscription(sid: "S-1-5-21-PARTNER-LOCKED");
        await lockedForeignRealm.Create().ProcessEventAsync(Event(), default);
        lockedForeignRealm.Outbox.Rows.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Allowed_subject_is_delivered_positive_control()
    {
        var partnerRealm = new Autheris.Domain.Identity.IdentityRealm("partner-realm", Autheris.Domain.Identity.IdentityRealmKind.EntraWorkforce, Autheris.Domain.Identity.TenantBindingSpecification.Fixed(new TenantId("tenant-a")));
        var activeUser = new Autheris.Domain.Identity.ScimUser("S-1-5-21-CREATOR", "ext-1", "creator@example.com", "Creator", "creator@example.com", true, null, Now, Now, ObjectSid: "S-1-5-21-CREATOR");
        var f = new Fixture
        {
            RealmRegistry = new Autheris.Tests.Unit.Security.FakeIdentityRealmRegistry([partnerRealm]),
            IdentityStore = Autheris.Tests.Unit.Security.NullFake.Create<IIdentityStoreRepository>((method, _) =>
                method.Name == nameof(IIdentityStoreRepository.GetUserAsync) ? Task.FromResult<Autheris.Domain.Identity.ScimUser?>(activeUser) : Autheris.Tests.Unit.Security.NullFake.UseDefault)
        };
        await f.AddSubscription(sid: "S-1-5-21-CREATOR");
        await f.Create().ProcessEventAsync(Event(), default);
        f.Outbox.Rows.ShouldHaveSingleItem().SubscriptionId.ShouldBe("sub-1");
    }
}
