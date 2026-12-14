namespace Autheris.Tests.Unit.Webhooks;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Webhooks;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Webhook behaviour after the single-domain conversion: legacy protected secrets keep decrypting and are re-wrapped, every subscription
/// receives the matching governance events, and platform events reach only subscriptions that opted in.
/// </summary>
[Trait("Category", "Security")]
public sealed class SingleDomainWebhookSecurityTests
{
    private const string LegacyDomainId = "acme";
    private const string SubscriptionId = "s1";
    private static readonly byte[] Kek = Encoding.UTF8.GetBytes(new string('k', 40));

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebhookSecret_LegacyAad_DecryptsAndRewraps()
    {
        var protector = new KeyVaultWebhookSecretProtector(new FakeKeyVault(Kek), new FakeDomainIdentity(LegacyDomainId));
        var legacySecret = LegacyProtect(LegacyDomainId, SubscriptionId, "plain-secret");
        var legacyHeaders = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [CdcCustomHeaders.ProtectedKey] = LegacyProtect(LegacyDomainId, SubscriptionId, JsonSerializer.Serialize(new Dictionary<string, string> { ["X-Api-Key"] = "header-token" })),
        };
        protector.IsLegacy(legacySecret).ShouldBeTrue();

        var store = new InMemoryCloudEventSubscriptionStore();
        await store.RegisterSubscriptionAsync(new CloudEventWebhookSubscription(SubscriptionId, "https://e.test/h", "*", [], legacySecret, CustomHeaders: legacyHeaders));
        var resolver = CreateResolver(store, protector, new GatewayOptions());

        var target = await resolver.ResolveAsync(CloudEventRow(), CancellationToken.None);

        target.ShouldNotBeNull();
        target.Secret.ShouldBe("plain-secret");
        var headers = target.CustomHeaders.ShouldNotBeNull();
        headers["X-Api-Key"].ShouldBe("header-token");

        var persisted = await store.GetSubscriptionAsync(SubscriptionId);
        persisted.ShouldNotBeNull();
        persisted.HmacSecret.ShouldStartWith(KeyVaultWebhookSecretProtector.Prefix);
        persisted.HmacSecret.ShouldNotContain("plain-secret");
        protector.IsLegacy(persisted.HmacSecret).ShouldBeFalse();
        protector.Unprotect(SubscriptionId, persisted.HmacSecret).ShouldBe("plain-secret");

        var persistedHeaders = persisted.CustomHeaders.ShouldNotBeNull();
        persistedHeaders[CdcCustomHeaders.ProtectedKey].ShouldStartWith(KeyVaultWebhookSecretProtector.Prefix);
        protector.Unprotect(SubscriptionId, persistedHeaders[CdcCustomHeaders.ProtectedKey]).ShouldContain("header-token");

        // The re-wrapped row resolves to the same secret without further writes.
        var again = await resolver.ResolveAsync(CloudEventRow(), CancellationToken.None);
        again.ShouldNotBeNull();
        again.Secret.ShouldBe("plain-secret");
        (await store.GetSubscriptionAsync(SubscriptionId))!.HmacSecret.ShouldBe(persisted.HmacSecret);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WebhookSecret_LegacyAad_OfAnotherDomainId_FailsClosed()
    {
        var protector = new KeyVaultWebhookSecretProtector(new FakeKeyVault(Kek), new FakeDomainIdentity(LegacyDomainId));
        var foreign = LegacyProtect("other", SubscriptionId, "plain-secret");

        Should.Throw<WebhookSecretUnavailableException>(() => protector.Unprotect(SubscriptionId, foreign));
        Should.Throw<WebhookSecretUnavailableException>(() => protector.Unprotect("s2", LegacyProtect(LegacyDomainId, SubscriptionId, "plain-secret")));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebhookSecret_RewrapFailure_IsSwallowed_AndNeverBlocksDelivery()
    {
        var protector = new KeyVaultWebhookSecretProtector(new FakeKeyVault(Kek), new FakeDomainIdentity(LegacyDomainId));
        var legacy = LegacyProtect(LegacyDomainId, SubscriptionId, "plain-secret");

        var rewrapped = await WebhookSecretRewrap.TryRewrapAsync(
            protector,
            SubscriptionId,
            legacy,
            "plain-secret",
            (_, _) => throw new InvalidOperationException("store unavailable"),
            NullLogger.Instance,
            CancellationToken.None);

        rewrapped.ShouldBeFalse();

        var current = protector.Protect(SubscriptionId, "plain-secret");
        var persisted = false;
        (await WebhookSecretRewrap.TryRewrapAsync(
            protector,
            SubscriptionId,
            current,
            "plain-secret",
            (_, _) =>
            {
                persisted = true;
                return ValueTask.FromResult(true);
            },
            NullLogger.Instance,
            CancellationToken.None)).ShouldBeFalse();
        persisted.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlatformEvent_DeliveredOnlyToSubscriptionsIncludingPlatformEvents()
    {
        var outbox = new RecordingOutbox();
        var options = new GatewayOptions
        {
            Webhooks = new WebhooksOptions
            {
                Subscriptions =
                [
                    new WebhookSubscription { Id = "domain-only", TargetUrl = "https://a.test/h", Secret = "secret-a", EventFilters = ["*"] },
                    new WebhookSubscription { Id = "with-platform", TargetUrl = "https://b.test/h", Secret = "secret-b", IncludePlatformEvents = true },
                    new WebhookSubscription { Id = "platform-filter-only", TargetUrl = "https://c.test/h", Secret = "secret-c", EventFilters = ["platform.*"] },
                ],
            },
        };
        var dispatcher = new WebhookDispatcherService(outbox, Options.Create(options), NullLogger<WebhookDispatcherService>.Instance);

        await dispatcher.DispatchEventAsync(new TestEvent("ev-platform", "platform.config.finding"));

        outbox.Enqueued.Select(m => m.SubscriptionId).ToArray().ShouldBe(new[] { "with-platform" });

        // A queued platform row is re-checked at delivery time: a subscription without the opt-in never resolves it.
        var resolver = CreateResolver(new InMemoryCloudEventSubscriptionStore(), protector: null, options);
        (await resolver.ResolveAsync(ConfiguredRow("domain-only", "platform.config.finding"), CancellationToken.None)).ShouldBeNull();
        (await resolver.ResolveAsync(ConfiguredRow("platform-filter-only", "platform.config.finding"), CancellationToken.None)).ShouldBeNull();
        (await resolver.ResolveAsync(ConfiguredRow("with-platform", "platform.config.finding"), CancellationToken.None)).ShouldNotBeNull();

        new WebhookSubscription { IncludePlatformEvents = false }.MatchesEvent("governance.consent.decided", isPlatformEvent: true).ShouldBeFalse();
        new WebhookSubscription { IncludePlatformEvents = true }.MatchesEvent("governance.consent.decided", isPlatformEvent: true).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Webhook_SubscriptionWithoutFilters_ReceivesAllMatchingEvents_Documented()
    {
        // A subscription without any scope configuration was dormant before the single-domain conversion. It is live now and receives
        // every matching governance event (listed at startup), but still no platform event.
        var outbox = new RecordingOutbox();
        var options = new GatewayOptions
        {
            Webhooks = new WebhooksOptions
            {
                Subscriptions = [new WebhookSubscription { Id = "formerly-dormant", TargetUrl = "https://a.test/h", Secret = "secret-a" }],
            },
        };
        var dispatcher = new WebhookDispatcherService(outbox, Options.Create(options), NullLogger<WebhookDispatcherService>.Instance);

        await dispatcher.DispatchEventAsync(new AccessPlanCreatedEvent("ev-1", "plan-1", "sales.orders", "S-1-5-21-1", 1, DateTimeOffset.UtcNow));
        await dispatcher.DispatchEventAsync(new SecurityAlertEvent("ev-2", "JAILBREAK", "HIGH", "blocked", null, "S-1-5-21-1", DateTimeOffset.UtcNow));
        await dispatcher.DispatchEventAsync(new TestEvent("ev-3", "platform.node.started"));

        outbox.Enqueued.Select(m => m.EventId).ToArray().ShouldBe(new[] { "ev-1", "ev-2" });
        outbox.Enqueued.ShouldAllBe(m => m.SubscriptionId == "formerly-dormant");
    }

    private static WebhookSubscriptionResolver CreateResolver(ICloudEventSubscriptionStore store, IWebhookSecretProtector? protector, GatewayOptions options)
    {
        var services = new ServiceCollection();
        services.AddSingleton(store);
        if (protector is not null)
        {
            services.AddSingleton(protector);
        }

        return new WebhookSubscriptionResolver(Options.Create(options), services.BuildServiceProvider(), NullLogger<WebhookSubscriptionResolver>.Instance);
    }

    private static WebhookOutboxMessage CloudEventRow() =>
        CloudEventOutboxMessageFactory.Create(
            new CloudEventWebhookSubscription(SubscriptionId, "https://e.test/h", "*", [], "x"),
            new CloudEventEnvelope("1.0", "cdc-1", "/src", "autheris.cdc.insert", DateTimeOffset.UtcNow, "application/json", new { a = 1 }),
            DateTimeOffset.UtcNow,
            3);

    private static WebhookOutboxMessage ConfiguredRow(string subscriptionId, string eventType) =>
        new(
            Id: Guid.NewGuid().ToString("N"),
            Source: WebhookSubscriptionSource.Configured,
            SubscriptionId: subscriptionId,
            EventId: "ev",
            EventType: eventType,
            EventSource: "https://autheris.gateway/events",
            EventTime: DateTimeOffset.UtcNow,
            PayloadJson: "{}",
            Attempt: 0,
            MaxAttempts: 3,
            State: WebhookOutboxState.Pending,
            NextAttemptAt: DateTimeOffset.UtcNow,
            LeaseUntil: null,
            LeaseOwner: null,
            LastStatusCode: null,
            LastErrorCode: null,
            CreatedAt: DateTimeOffset.UtcNow);

    /// <summary>Writes a value exactly as the protector did before the conversion: <c>enc:v1:</c> with AAD <c>"{tenant}|{subscription}"</c>.</summary>
    private static string LegacyProtect(string legacyDomainId, string subscriptionId, string plaintext)
    {
        var key = SHA256.HashData(Kek);
        var data = Encoding.UTF8.GetBytes(plaintext);
        var blob = new byte[12 + 16 + data.Length];
        RandomNumberGenerator.Fill(blob.AsSpan(0, 12));
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(blob.AsSpan(0, 12), data, blob.AsSpan(28), blob.AsSpan(12, 16), Encoding.UTF8.GetBytes($"{legacyDomainId}|{subscriptionId}"));
        return KeyVaultWebhookSecretProtector.LegacyPrefix + Convert.ToBase64String(blob);
    }

    private sealed record TestEvent(string EventId, string EventType) : IGatewayEvent
    {
        public DateTimeOffset Timestamp { get; } = DateTimeOffset.UtcNow;

        public string? CorrelationId => null;
    }

    private sealed class FakeKeyVault(byte[] kek) : IKeyVaultSecretProvider
    {
        public byte[] GetSecretBytes(string secretRef) =>
            secretRef == KeyVaultWebhookSecretProtector.KekSecretRef ? kek : throw new InvalidOperationException("unknown secret");
    }

    private sealed class FakeDomainIdentity(string legacyDomainId) : IGovernanceDomainIdentity
    {
        public string LegacyDomainId { get; } = legacyDomainId;
    }

    private sealed class RecordingOutbox : IWebhookOutbox
    {
        public List<WebhookOutboxMessage> Enqueued { get; } = [];

        public Task<bool> EnqueueAsync(WebhookOutboxMessage message, CancellationToken ct = default)
        {
            Enqueued.Add(message);
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<WebhookOutboxMessage>> ClaimBatchAsync(int limit, DateTimeOffset now, TimeSpan lease, string leaseOwner, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> CompleteAsync(string id, string leaseOwner, int statusCode, DateTimeOffset now, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> RescheduleAsync(string id, string leaseOwner, DateTimeOffset nextAttemptAt, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> DeadLetterAsync(string id, string leaseOwner, int? statusCode, string errorCode, DateTimeOffset now, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<int> DeferSubscriptionAsync(WebhookSubscriptionSource source, string subscriptionId, DateTimeOffset until, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<WebhookDeadLetter>> ListDeadLettersAsync(WebhookOwnerScope scope, int limit, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<long> CountPendingAsync(CancellationToken ct = default) => throw new NotSupportedException();

        public Task<int> PurgeAsync(DateTimeOffset deliveredBefore, DateTimeOffset deadBefore, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
