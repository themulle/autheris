namespace Autheris.Tests.Unit.Streaming;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Runtime.Cluster;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Application.Webhooks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class CdcWebhookDeliveryPartitioningTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");

    private sealed class RecordingOutbox : IWebhookOutbox
    {
        public List<WebhookOutboxMessage> Rows { get; } = [];

        public Task<bool> EnqueueAsync(WebhookOutboxMessage message, CancellationToken ct = default)
        {
            Rows.Add(message);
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

    private sealed class AllowEnforcer : IStreamRlsPolicyEnforcer
    {
        public ValueTask<StreamSecurityDecision> EvaluateAndMaskAsync(CdcEvent cdcEvent, ClaimsPrincipal subscriber, CancellationToken ct = default) =>
            ValueTask.FromResult(new StreamSecurityDecision(true, cdcEvent.After!));
    }

    private static readonly string[] Nodes = ["node-a", "node-b", "node-c"];

    private static async Task<InMemoryCloudEventSubscriptionStore> CreateStoreAsync(int count)
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        for (var i = 0; i < count; i++)
        {
            await store.RegisterSubscriptionAsync(new CloudEventWebhookSubscription(
                $"sub-{i:D2}",
                "https://example.test/hook",
                "*",
                [],
                "enc:v1:secret",
                CreatedBySid: "S-1-5-21-CREATOR",
                CreatedByGroupSids: [],
                CreatedByRoles: [],
                CreatedAt: Now.AddMinutes(-1)));
        }

        return store;
    }

    /// <summary>One delivery service and outbox per simulated replica, all sharing the subscription store and the live membership.</summary>
    private static Dictionary<string, (CdcWebhookDeliveryService Service, RecordingOutbox Outbox)> CreateCluster(ICloudEventSubscriptionStore store)
    {
        var scopeFactory = CreateScopeFactory();
        var monitor = new Autheris.Tests.Common.StaticOptionsMonitor<CdcWebhooksOptions>(new CdcWebhooksOptions { Enabled = true, SubscriptionCacheSeconds = 5 });
        var time = new FakeTimeProvider(Now);
        var cluster = new Dictionary<string, (CdcWebhookDeliveryService, RecordingOutbox)>(StringComparer.Ordinal);

        foreach (var node in Nodes)
        {
            var peerState = new ClusterPeerState();
            peerState.Record(new ClusterTopologyVerdict(ClusterTopologyStatus.Clustered, Nodes.Length), node, Nodes);
            var outbox = new RecordingOutbox();
            cluster[node] = (new CdcWebhookDeliveryService(
                Substitute.For<ICdcEventChannel>(),
                store,
                scopeFactory,
                new CloudEventTransformer(),
                outbox,
                Substitute.For<IAuditWriter>(),
                monitor,
                Options.Create(new GatewayOptions { HitLStepUp = new HitLStepUpOptions { Enabled = false } }),
                time,
                NullLogger<CdcWebhookDeliveryService>.Instance,
                compatFeed: null,
                peerState: peerState), outbox);
        }

        return cluster;
    }

    [Fact]
    public async Task ProcessEventAsync_PartitionsSubscriptionsAcrossLiveReplicas_ViaRendezvousHash()
    {
        var cluster = CreateCluster(await CreateStoreAsync(30));
        var cdcEvent = new CdcEvent(
            "evt-partition-1",
            Orders,
            CdcOperation.Insert,
            null,
            new Dictionary<string, object?> { ["id"] = 42 },
            Now);

        foreach (var (service, _) in cluster.Values)
        {
            await service.ProcessEventAsync(cdcEvent, CancellationToken.None);
        }

        // Two replicas own each subscription (the outbox deduplicates the second insert), so no subscription depends on a single replica.
        var deliveredSubIds = cluster.Values.SelectMany(n => n.Outbox.Rows).Select(r => r.SubscriptionId).ToList();
        deliveredSubIds.Count.ShouldBe(60);
        deliveredSubIds.GroupBy(id => id, StringComparer.Ordinal).ShouldAllBe(g => g.Count() == 2);
        // The dedupe key (source, subscription, event id) is the same on both replicas, so the outbox keeps one row per subscription.
        cluster.Values.SelectMany(n => n.Outbox.Rows).GroupBy(r => (r.Source, r.SubscriptionId, r.EventId))
            .Count().ShouldBe(30);
        foreach (var dead in Nodes)
        {
            cluster.Where(n => n.Key != dead).SelectMany(n => n.Value.Outbox.Rows).Select(r => r.SubscriptionId)
                .Distinct(StringComparer.Ordinal).Count().ShouldBe(30, $"every subscription is still enqueued when {dead} is gone");
        }
    }

    [Theory]
    [InlineData("node-a")]
    [InlineData("node-b")]
    [InlineData("node-c")]
    public async Task ProcessStreamEventAsync_CompatFeedLeaseHolder_DeliversToEverySubscriptionExactlyOnce(string leaseHolder)
    {
        // #2011 H-1: the durable-stream compatibility feed runs only on the replica holding the compat lease, so the rendezvous
        // partition filter must not discard the subscriptions owned by the other replicas.
        var cluster = CreateCluster(await CreateStoreAsync(30));
        var streamEvent = new CdcEvent(
            "stream-1:000000000000000042",
            Orders,
            CdcOperation.Insert,
            null,
            new Dictionary<string, object?> { ["id"] = 42 },
            Now);

        // Only the lease holder runs the compat feed; the other replicas never see the stream event.
        await cluster[leaseHolder].Service.ProcessStreamEventAsync(streamEvent, CancellationToken.None);

        var delivered = cluster.Values.SelectMany(n => n.Outbox.Rows).Select(r => r.SubscriptionId).ToList();
        delivered.Count.ShouldBe(30);
        delivered.Distinct(StringComparer.Ordinal).Count().ShouldBe(30);
        cluster[leaseHolder].Outbox.Rows.Count.ShouldBe(30);
    }

    private static IServiceScopeFactory CreateScopeFactory()
    {
        var sc = new ServiceCollection();
        sc.AddScoped<IStreamRlsPolicyEnforcer, AllowEnforcer>();
        return sc.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
    }
}
