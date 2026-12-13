namespace Autheris.Tests.Unit.Webhooks;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Webhooks;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class WebhookDispatcherServiceTests
{
    [Fact]
    public void WebhookSignature_ComputeHex_ProducesValidExpectedSignature()
    {
        const string secret = "super-secret-key-123";
        const string payload = "test-payload-content";

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var expectedHex = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();

        WebhookSignature.ComputeHex(secret, payload).ShouldBe(expectedHex);
    }

    [Theory]
    [InlineData("governance.access_plan.created", "governance.*", true)]
    [InlineData("governance.access_plan.applied", "governance.*", true)]
    [InlineData("catalog.dataset.state_changed", "governance.*", false)]
    [InlineData("catalog.dataset.state_changed", "*", true)]
    [InlineData("security.alert", "security.alert", true)]
    [InlineData("security.policy.denied", "security.alert", false)]
    public void WebhookSubscription_MatchesEvent_MatchesCorrectly(string eventType, string filter, bool expectedMatch)
    {
        // Arrange
        var subscription = new WebhookSubscription
        {
            IsActive = true,
            EventFilters = [filter]
        };

        // Act
        var isMatch = subscription.MatchesEvent(eventType);

        // Assert
        isMatch.ShouldBe(expectedMatch);
    }

    [Fact]
    public void SR_M_12_SubscriptionWithoutPlatformOptIn_ReceivesNoPlatformEvents()
    {
        var subscription = new WebhookSubscription { IsActive = true, EventFilters = ["*"] };

        subscription.MatchesEvent("security.alert").ShouldBeTrue();
        subscription.MatchesEvent("security.alert", isPlatformEvent: true).ShouldBeFalse();
    }

    [Fact]
    public void SR_M_12_PlatformOptIn_ReceivesPlatformAndDomainEvents()
    {
        var subscription = new WebhookSubscription { IsActive = true, IncludePlatformEvents = true, EventFilters = ["*"] };

        subscription.MatchesEvent("security.alert").ShouldBeTrue();
        subscription.MatchesEvent("security.alert", isPlatformEvent: true).ShouldBeTrue();
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(3, 3)]
    [InlineData(int.MaxValue, WebhookSubscription.MaxAllowedAttempts)]
    public void SR_M_13_MaxAttempts_IsClamped(int configured, int expected)
    {
        new WebhookSubscription { MaxAttempts = configured }.EffectiveMaxAttempts.ShouldBe(expected);
    }

    [Fact]
    public async Task DispatchEventAsync_EnqueuesCloudEventRow_ForMatchingSubscriptionsOnly()
    {
        var enqueued = new List<WebhookOutboxMessage>();
        var outbox = Substitute.For<IWebhookOutbox>();
        outbox.EnqueueAsync(Arg.Do<WebhookOutboxMessage>(enqueued.Add), Arg.Any<CancellationToken>()).Returns(true);
        var options = Options.Create(new GatewayOptions
        {
            Webhooks = new WebhooksOptions
            {
                Subscriptions =
                [
                    new WebhookSubscription { Id = "sub-1", TargetUrl = "https://receiver.internal/webhook", EventFilters = ["governance.*"], Secret = "secret-key-456", MaxAttempts = 4 },
                    new WebhookSubscription { Id = "sub-2", TargetUrl = "https://other.internal/webhook", EventFilters = ["catalog.*"], Secret = "secret-key-789" }
                ]
            }
        });
        IHostEnvironment env = new TestHostEnvironment("Development");
        var dispatcher = new WebhookDispatcherService(outbox, options, NullLogger<WebhookDispatcherService>.Instance, env);

        await dispatcher.DispatchEventAsync(new AccessPlanCreatedEvent(
            EventId: "ev-test-100", PlanId: "plan-100", DatasetId: "sales.orders", RequesterSid: "admin-user", GrantCount: 2, Timestamp: DateTimeOffset.UtcNow));

        var row = enqueued.ShouldHaveSingleItem();
        row.SubscriptionId.ShouldBe("sub-1");
        row.EventId.ShouldBe("ev-test-100");
        row.EventType.ShouldBe("governance.access_plan.created");
        row.EventSource.ShouldBe("https://autheris.gateway/events");
        row.MaxAttempts.ShouldBe(4);
        row.State.ShouldBe(WebhookOutboxState.Pending);
        row.PayloadJson.ShouldContain("ev-test-100");
    }
}
