namespace Autheris.Tests.Unit.Security;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Security;
using Autheris.Application.State;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class InboundWebhookVerifierTests
{
    private const string Secret = "inbound-webhook-secret-for-tests";
    private static readonly byte[] SecretBytes = Encoding.UTF8.GetBytes(Secret);
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("""{"eventId":"evt_1"}""");

    private static readonly InboundWebhookProfile BodyProfile = new() { Name = "test-body", MaxBodyBytes = 1024 };

    private static readonly InboundWebhookProfile TimestampProfile = new()
    {
        Name = "test-ts",
        MaxBodyBytes = 1024,
        MacInput = InboundWebhookMacInput.TimestampDotBody,
        RequireDeliveryId = true,
        RequireSha256Prefix = true
    };

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));
    private readonly InMemoryClusterStateProvider _store;

    public InboundWebhookVerifierTests() => _store = new InMemoryClusterStateProvider(_time);

    private InboundWebhookVerifier Verifier(IDistributedClusterStateProvider? store = null) => new(store ?? _store, _time);

    private static string BodySignature(byte[] body, string secret = Secret) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), body));

    private string Now() => _time.GetUtcNow().ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Body_mac_is_accepted_with_and_without_prefix_and_in_upper_case(bool prefix, bool upper)
    {
        var hex = BodySignature(Body);
        var signature = (prefix ? "sha256=" : string.Empty) + (upper ? hex.ToUpperInvariant() : hex);

        var result = await Verifier().VerifyAsync(BodyProfile, Body, new InboundWebhookDelivery(signature), SecretBytes);

        result.Outcome.ShouldBe(InboundWebhookOutcome.Verified);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("   ")]
    [InlineData("zz")]
    [InlineData("abcdef")]
    [InlineData("bypassed")]
    [InlineData("gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg")]
    public async Task Missing_malformed_or_wrong_length_signature_is_unauthorized(string? signature)
    {
        var result = await Verifier().VerifyAsync(BodyProfile, Body, new InboundWebhookDelivery(signature), SecretBytes);

        result.Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
        result.Reason.ShouldBe("SIGNATURE");
    }

    [Fact]
    public async Task Wrong_secret_or_changed_body_is_unauthorized()
    {
        (await Verifier().VerifyAsync(BodyProfile, Body, new InboundWebhookDelivery(BodySignature(Body, "wrong-secret")), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
        var changed = Encoding.UTF8.GetBytes("""{"eventId":"evt_1"} """);
        (await Verifier().VerifyAsync(BodyProfile, changed, new InboundWebhookDelivery(BodySignature(Body)), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    [Fact]
    public async Task Blank_secret_rejects_every_signature_including_the_empty_key_mac()
    {
        var emptyKeyMac = Convert.ToHexStringLower(HMACSHA256.HashData(Array.Empty<byte>(), Body));

        (await Verifier().VerifyAsync(BodyProfile, Body, new InboundWebhookDelivery(emptyKeyMac), ReadOnlyMemory<byte>.Empty))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    [Fact]
    public async Task Prefix_is_rejected_on_a_bare_hex_header_and_required_where_the_profile_says_so()
    {
        var hex = BodySignature(Body);
        (await Verifier().VerifyAsync(BodyProfile, Body, new InboundWebhookDelivery("sha256=" + hex, SignatureMayCarryPrefix: false), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);

        var ts = Now();
        var mac = InboundWebhookVerifier.Sign(SecretBytes, Body, ts)["sha256=".Length..];
        (await Verifier().VerifyAsync(TimestampProfile, Body, new InboundWebhookDelivery(mac, Timestamp: ts, DeliveryId: "d-1"), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    [Fact]
    public async Task Oversize_body_is_refused_before_the_signature_is_checked()
    {
        var large = new byte[BodyProfile.MaxBodyBytes + 1];

        var result = await Verifier().VerifyAsync(BodyProfile, large, new InboundWebhookDelivery(BodySignature(large)), SecretBytes);

        result.Outcome.ShouldBe(InboundWebhookOutcome.TooLarge);
    }

    [Fact]
    public async Task Timestamp_bound_mac_accepts_a_fresh_delivery()
    {
        var ts = Now();
        var delivery = new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, ts), Timestamp: ts, DeliveryId: "d-1");

        (await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Verified);
    }

    [Theory]
    [InlineData(-301)]
    [InlineData(301)]
    public async Task Stale_or_future_timestamp_is_unauthorized_even_when_correctly_signed(int offsetSeconds)
    {
        var ts = (_time.GetUtcNow().ToUnixTimeSeconds() + offsetSeconds).ToString(CultureInfo.InvariantCulture);
        var delivery = new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, ts), Timestamp: ts, DeliveryId: "d-1");

        var result = await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes);

        result.Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
        result.Reason.ShouldBe("TIMESTAMP");
    }

    [Fact]
    public async Task Timestamp_is_part_of_the_mac()
    {
        var signedAt = Now();
        var presentedAt = (_time.GetUtcNow().ToUnixTimeSeconds() - 1).ToString(CultureInfo.InvariantCulture);
        var delivery = new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, signedAt), Timestamp: presentedAt, DeliveryId: "d-1");

        (await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    [Theory]
    [InlineData(null, "1")]
    [InlineData("d-1", null)]
    [InlineData("d-1", "not-a-number")]
    public async Task Missing_delivery_id_or_timestamp_is_unauthorized(string? deliveryId, string? timestamp)
    {
        var ts = timestamp == "1" ? Now() : timestamp;
        var delivery = new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, ts ?? Now()), Timestamp: ts, DeliveryId: deliveryId);

        (await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    [Fact]
    public async Task Replayed_delivery_id_is_a_duplicate()
    {
        var ts = Now();
        var delivery = new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, ts), Timestamp: ts, DeliveryId: "d-1");

        (await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Verified);
        (await Verifier().VerifyAsync(TimestampProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Duplicate);
    }

    [Fact]
    public async Task Signed_delivery_reposted_under_a_new_delivery_id_is_a_duplicate()
    {
        // the delivery id is not covered by the MAC, so the replay key is the signed timestamp and body only
        var ts = Now();
        var signature = InboundWebhookVerifier.Sign(SecretBytes, Body, ts);

        (await Verifier().VerifyAsync(TimestampProfile, Body, new InboundWebhookDelivery(signature, Timestamp: ts, DeliveryId: "d-1"), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Verified);
        (await Verifier().VerifyAsync(TimestampProfile, Body, new InboundWebhookDelivery(signature, Timestamp: ts, DeliveryId: "d-2"), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Duplicate);
    }

    [Fact]
    public async Task Same_body_signed_with_a_new_timestamp_is_a_new_delivery()
    {
        var first = Now();
        (await Verifier().VerifyAsync(TimestampProfile, Body, new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, first), Timestamp: first, DeliveryId: "d-1"), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Verified);

        _time.Advance(TimeSpan.FromSeconds(1));
        var second = Now();
        (await Verifier().VerifyAsync(TimestampProfile, Body, new InboundWebhookDelivery(InboundWebhookVerifier.Sign(SecretBytes, Body, second), Timestamp: second, DeliveryId: "d-1"), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Verified);
    }

    [Fact]
    public async Task Replayed_body_without_delivery_id_is_a_duplicate_and_a_different_body_is_not()
    {
        var delivery = new InboundWebhookDelivery(BodySignature(Body));
        (await Verifier().VerifyAsync(BodyProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Verified);
        (await Verifier().VerifyAsync(BodyProfile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Duplicate);

        var other = Encoding.UTF8.GetBytes("""{"eventId":"evt_2"}""");
        (await Verifier().VerifyAsync(BodyProfile, other, new InboundWebhookDelivery(BodySignature(other)), SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Verified);
    }

    [Fact]
    public async Task Missing_or_failing_replay_store_is_unavailable()
    {
        var delivery = new InboundWebhookDelivery(BodySignature(Body));

        (await new InboundWebhookVerifier(null, _time).VerifyAsync(BodyProfile, Body, delivery, SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unavailable);
        (await Verifier(new FailingStore()).VerifyAsync(BodyProfile, Body, delivery, SecretBytes))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unavailable);
    }

    [Fact]
    public async Task Profile_without_replay_store_leaves_replay_to_the_caller()
    {
        var profile = BodyProfile with { Name = "caller-dedupe", UsesReplayStore = false };
        var delivery = new InboundWebhookDelivery(BodySignature(Body));

        (await new InboundWebhookVerifier(null, _time).VerifyAsync(profile, Body, delivery, SecretBytes)).Outcome.ShouldBe(InboundWebhookOutcome.Verified);
    }

    [Fact]
    public async Task Bypass_applies_only_to_profiles_that_honour_it_and_never_skips_size_or_replay()
    {
        var unsigned = new InboundWebhookDelivery("not-a-signature");
        (await Verifier().VerifyAsync(BodyProfile, Body, unsigned, SecretBytes, bypassSignature: true))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);

        var bypassProfile = BodyProfile with { Name = "bypass", HonoursSignatureBypass = true };
        (await Verifier().VerifyAsync(bypassProfile, Body, unsigned, SecretBytes, bypassSignature: true)).Outcome.ShouldBe(InboundWebhookOutcome.Verified);
        (await Verifier().VerifyAsync(bypassProfile, Body, unsigned, SecretBytes, bypassSignature: true)).Outcome.ShouldBe(InboundWebhookOutcome.Duplicate);
        (await Verifier().VerifyAsync(bypassProfile, new byte[2048], unsigned, SecretBytes, bypassSignature: true))
            .Outcome.ShouldBe(InboundWebhookOutcome.TooLarge);
        (await Verifier().VerifyAsync(bypassProfile, Body, unsigned, SecretBytes, bypassSignature: false))
            .Outcome.ShouldBe(InboundWebhookOutcome.Unauthorized);
    }

    /// <summary>A replay store whose counter is down.</summary>
    private sealed class FailingStore : IDistributedClusterStateProvider
    {
        private readonly InMemoryClusterStateProvider _inner = new();

        public ValueTask<long?> IncrementAsync(string key, long delta, TimeSpan ttl, CancellationToken ct = default) =>
            throw new ClusterStateUnavailableException("Simulated store outage.");

        public ValueTask<T?> GetAsync<T>(string key, CancellationToken ct = default) => _inner.GetAsync<T>(key, ct);
        public ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => _inner.SetAsync(key, value, ttl, ct);
        public ValueTask<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) => _inner.SetIfNotExistsAsync(key, value, ttl, ct);
        public ValueTask<bool> RemoveAsync(string key, CancellationToken ct = default) => _inner.RemoveAsync(key, ct);
        public ValueTask<(BudgetConsumeOutcome Outcome, long ConsumedAfter)> TryConsumeBudgetAsync(string key, long cost, long limit, TimeSpan ttl, CancellationToken ct = default) => _inner.TryConsumeBudgetAsync(key, cost, limit, ttl, ct);
        public ValueTask PublishEventAsync<T>(string channel, T payload, CancellationToken ct = default) => _inner.PublishEventAsync(channel, payload, ct);
        public IAsyncDisposable SubscribeAsync<T>(string channel, Func<T, ValueTask> handler, CancellationToken ct = default) => _inner.SubscribeAsync(channel, handler, ct);
        public ValueTask<IAsyncDisposable?> TryAcquireLockAsync(string resourceKey, TimeSpan expiry, CancellationToken ct = default) => _inner.TryAcquireLockAsync(resourceKey, expiry, ct);
        public ValueTask<IDistributedLease?> TryAcquireLeaseAsync(string resourceKey, TimeSpan ttl, CancellationToken ct = default) => _inner.TryAcquireLeaseAsync(resourceKey, ttl, ct);
        public ValueTask<bool?> TryAcquireSlotAsync(string setKey, string member, int limit, TimeSpan ttl, CancellationToken ct = default) => _inner.TryAcquireSlotAsync(setKey, member, limit, ttl, ct);
        public ValueTask<bool> RenewSlotAsync(string setKey, string member, TimeSpan ttl, CancellationToken ct = default) => _inner.RenewSlotAsync(setKey, member, ttl, ct);
        public ValueTask ReleaseSlotAsync(string setKey, string member, CancellationToken ct = default) => _inner.ReleaseSlotAsync(setKey, member, ct);
    }
}
