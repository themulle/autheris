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

    [Fact]
    public async Task ProcessEventAsync_PartitionsSubscriptionsAcrossLiveReplicas_ViaRendezvousHash()
    {
        var store = new InMemoryCloudEventSubscriptionStore();
        for (var i = 0; i < 30; i++)
        {
            var sub = new CloudEventWebhookSubscription(
                $"sub-{i:D2}",
                "https://example.test/hook",
                "*",
                [],
                "enc:v1:secret",
                CreatedBySid: "S-1-5-21-CREATOR",
                CreatedByGroupSids: [],
                CreatedByRoles: [],
                CreatedAt: Now.AddMinutes(-1));
            await store.RegisterSubscriptionAsync(sub);
        }

        string[] nodes = ["node-a", "node-b", "node-c"];
        var outboxes = new Dictionary<string, RecordingOutbox>(StringComparer.Ordinal);
        var services = new List<CdcWebhookDeliveryService>();

        var scopeFactory = CreateScopeFactory();
        var monitor = Substitute.For<IOptionsMonitor<CdcWebhooksOptions>>();
        monitor.CurrentValue.Returns(new CdcWebhooksOptions { Enabled = true, SubscriptionCacheSeconds = 5 });
        var time = new FakeTimeProvider(Now);

        foreach (var node in nodes)
        {
            var peerState = new ClusterPeerState();
            peerState.Record(new ClusterTopologyVerdict(ClusterTopologyStatus.Clustered, nodes.Length), node, nodes);
            var outbox = new RecordingOutbox();
            outboxes[node] = outbox;
            services.Add(new CdcWebhookDeliveryService(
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
                peerState: peerState));
        }

        var cdcEvent = new CdcEvent(
            "evt-partition-1",
            Orders,
            CdcOperation.Insert,
            null,
            new Dictionary<string, object?> { ["id"] = 42 },
            Now);

        foreach (var svc in services)
        {
            await svc.ProcessEventAsync(cdcEvent, CancellationToken.None);
        }

        var deliveredSubIds = outboxes.Values.SelectMany(o => o.Rows).Select(r => r.SubscriptionId).ToList();
        deliveredSubIds.Count.ShouldBe(30);
        deliveredSubIds.Distinct(StringComparer.Ordinal).Count().ShouldBe(30);
    }

    private static IServiceScopeFactory CreateScopeFactory()
    {
        var sc = new ServiceCollection();
        sc.AddScoped<IStreamRlsPolicyEnforcer, AllowEnforcer>();
        return sc.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
    }
}
