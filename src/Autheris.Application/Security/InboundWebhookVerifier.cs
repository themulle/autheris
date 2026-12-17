namespace Autheris.Application.Security;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.State;

/// <summary>What the HMAC-SHA256 of an inbound webhook covers.</summary>
public enum InboundWebhookMacInput
{
    /// <summary>The raw body only (OpenMetadata, dbt Cloud, GitHub push). Replay is bounded by the replay store window.</summary>
    Body,

    /// <summary><c>timestamp "." body</c>: the timestamp is signed, so a captured delivery cannot be replayed after the window.</summary>
    TimestampDotBody
}

/// <summary>The outcome of <see cref="InboundWebhookVerifier.VerifyAsync"/>.</summary>
public enum InboundWebhookOutcome
{
    Verified,
    Duplicate,
    Unauthorized,
    TooLarge,
    Unavailable
}

/// <summary>
/// The verification rules of one inbound webhook. The wire format (which header carries the signature, the timestamp and the delivery id)
/// stays with the endpoint; the checks themselves are the same for every webhook.
/// </summary>
public sealed record InboundWebhookProfile
{
    /// <summary>Stable webhook name; part of the default replay key prefix.</summary>
    public required string Name { get; init; }

    /// <summary>Upper bound of the body; larger bodies are refused before any MAC is computed.</summary>
    public required int MaxBodyBytes { get; init; }

    public InboundWebhookMacInput MacInput { get; init; } = InboundWebhookMacInput.Body;

    /// <summary>
    /// Allowed clock skew of a signed timestamp, both directions: the timestamp header of <see cref="InboundWebhookMacInput.TimestampDotBody"/>,
    /// or the event time inside a signed payload (<see cref="InboundWebhookVerifier.IsPayloadTimestampWithinWindow"/>).
    /// </summary>
    public TimeSpan TimestampWindow { get; init; } = InboundWebhookVerifier.DefaultTimestampWindow;

    /// <summary>When true a delivery without a delivery id is refused (401).</summary>
    public bool RequireDeliveryId { get; init; }

    public int MaxDeliveryIdLength { get; init; } = 100;

    /// <summary>When true the signature value must carry the <c>sha256=</c> prefix.</summary>
    public bool RequireSha256Prefix { get; init; }

    /// <summary>
    /// True (default): the verifier's replay store rejects a second delivery with the same delivery id (or, without one, the same body).
    /// False only for a webhook whose caller enforces a stronger persisted deduplication itself right after verification.
    /// </summary>
    public bool UsesReplayStore { get; init; } = true;

    /// <summary>How long a delivery is remembered by the replay store.</summary>
    public TimeSpan ReplayWindow { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Replay store key prefix; defaults to <c>webhook:replay:&lt;name&gt;:</c>.</summary>
    public string? ReplayKeyPrefix { get; init; }

    /// <summary>
    /// Whether the dangerous-configuration signature bypass applies to this webhook. Only webhooks that honoured it before keep it;
    /// the replay store and the size cap apply even when the signature is bypassed.
    /// </summary>
    public bool HonoursSignatureBypass { get; init; }

    internal string EffectiveReplayKeyPrefix => ReplayKeyPrefix ?? "webhook:replay:" + Name + ":";
}

/// <summary>The untrusted delivery values the endpoint selected from its provider-specific headers.</summary>
/// <param name="Signature">The presented signature (hex, optionally with <c>sha256=</c>).</param>
/// <param name="SignatureMayCarryPrefix">False for a header that carries the bare hex digest only (a <c>sha256=</c> value is then rejected).</param>
/// <param name="Timestamp">Unix seconds; required for <see cref="InboundWebhookMacInput.TimestampDotBody"/>.</param>
/// <param name="DeliveryId">Provider delivery id; the replay key when present, otherwise the body digest is.</param>
public sealed record InboundWebhookDelivery(string? Signature, bool SignatureMayCarryPrefix = true, string? Timestamp = null, string? DeliveryId = null);

/// <summary>The verification result; <see cref="Reason"/> is a fixed code for audit and metrics and is never sent to the caller.</summary>
public readonly record struct InboundWebhookVerification(InboundWebhookOutcome Outcome, string Reason)
{
    public bool IsVerified => Outcome == InboundWebhookOutcome.Verified;
}

/// <summary>
/// The one verifier of inbound webhooks (OpenMetadata, dbt Cloud, product sync, virtual-filter config sync). Order: size cap, required
/// headers and timestamp window, constant-time HMAC-SHA256 with the configured secret, then the replay store. It never parses the body and
/// never logs the secret, the signature or the body. A missing or unavailable replay store refuses the delivery (fail closed).
/// </summary>
public sealed class InboundWebhookVerifier(IDistributedClusterStateProvider? replayStore, TimeProvider? timeProvider = null)
{
    /// <summary>The default timestamp window of every inbound webhook (5 minutes, both directions).</summary>
    public static readonly TimeSpan DefaultTimestampWindow = TimeSpan.FromMinutes(5);

    private const string Sha256Prefix = "sha256=";
    private const int Sha256HexLength = 64;
    private const long MaxUnixSeconds = 253402300799;

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// Verifies one delivery. <paramref name="secret"/> is the webhook secret (empty = reject unless the bypass applies);
    /// <paramref name="bypassSignature"/> is honoured only when <see cref="InboundWebhookProfile.HonoursSignatureBypass"/> is set.
    /// </summary>
    public async ValueTask<InboundWebhookVerification> VerifyAsync(
        InboundWebhookProfile profile,
        ReadOnlyMemory<byte> body,
        InboundWebhookDelivery delivery,
        ReadOnlyMemory<byte> secret,
        bool bypassSignature = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(delivery);

        if (body.Length > profile.MaxBodyBytes)
        {
            return new(InboundWebhookOutcome.TooLarge, "TOO_LARGE");
        }

        var deliveryId = delivery.DeliveryId?.Trim();
        if (string.IsNullOrEmpty(deliveryId))
        {
            deliveryId = null;
        }

        if ((profile.RequireDeliveryId && deliveryId is null) || deliveryId?.Length > profile.MaxDeliveryIdLength)
        {
            return new(InboundWebhookOutcome.Unauthorized, "HEADERS");
        }

        string? timestamp = null;
        if (profile.MacInput == InboundWebhookMacInput.TimestampDotBody)
        {
            timestamp = delivery.Timestamp?.Trim();
            if (!long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
            {
                return new(InboundWebhookOutcome.Unauthorized, "HEADERS");
            }

            var age = _time.GetUtcNow() - DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(seconds, 0, MaxUnixSeconds));
            if (age > profile.TimestampWindow || age < -profile.TimestampWindow)
            {
                return new(InboundWebhookOutcome.Unauthorized, "TIMESTAMP");
            }
        }

        var bypass = bypassSignature && profile.HonoursSignatureBypass;
        if (!bypass && !SignatureMatches(profile, body.Span, delivery, timestamp, secret.Span))
        {
            return new(InboundWebhookOutcome.Unauthorized, "SIGNATURE");
        }

        return profile.UsesReplayStore
            ? await CheckReplayAsync(profile, body, deliveryId, ct).ConfigureAwait(false)
            : new(InboundWebhookOutcome.Verified, "OK");
    }

    /// <summary>
    /// The event time a signed payload carries (OpenMetadata <c>timestamp</c>), checked after verification against the profile's
    /// <see cref="InboundWebhookProfile.TimestampWindow"/> in both directions. Values above 10^10 are Unix milliseconds, others Unix seconds;
    /// a value outside the representable range is outside the window.
    /// </summary>
    public static bool IsPayloadTimestampWithinWindow(InboundWebhookProfile profile, long payloadTimestamp, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(profile);
        const long MaxUnixMilliseconds = MaxUnixSeconds * 1000;
        DateTimeOffset eventTime;
        if (payloadTimestamp > 10_000_000_000L)
        {
            if (payloadTimestamp > MaxUnixMilliseconds)
            {
                return false;
            }

            eventTime = DateTimeOffset.FromUnixTimeMilliseconds(payloadTimestamp);
        }
        else
        {
            if (payloadTimestamp < 0)
            {
                return false;
            }

            eventTime = DateTimeOffset.FromUnixTimeSeconds(payloadTimestamp);
        }

        var age = now - eventTime;
        return age <= profile.TimestampWindow && age >= -profile.TimestampWindow;
    }

    /// <summary>Computes the signature value (<c>sha256=</c> + lowercase hex) a sender presents for <paramref name="body"/>.</summary>
    public static string Sign(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> body, string? timestamp = null)
    {
        var mac = ComputeMac(secret, body, timestamp);
        return Sha256Prefix + Convert.ToHexStringLower(mac);
    }

    private static byte[] ComputeMac(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> body, string? timestamp)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, secret);
        if (timestamp is not null)
        {
            hmac.AppendData(Encoding.ASCII.GetBytes(timestamp + "."));
        }

        hmac.AppendData(body);
        return hmac.GetHashAndReset();
    }

    private static bool SignatureMatches(
        InboundWebhookProfile profile, ReadOnlySpan<byte> body, InboundWebhookDelivery delivery, string? timestamp, ReadOnlySpan<byte> secret)
    {
        if (secret.IsEmpty || string.IsNullOrWhiteSpace(delivery.Signature))
        {
            return false;
        }

        var hex = delivery.Signature.Trim();
        var hasPrefix = hex.StartsWith(Sha256Prefix, StringComparison.OrdinalIgnoreCase);
        if ((hasPrefix && !delivery.SignatureMayCarryPrefix) || (!hasPrefix && profile.RequireSha256Prefix))
        {
            return false;
        }

        if (hasPrefix)
        {
            hex = hex[Sha256Prefix.Length..];
        }

        if (hex.Length != Sha256HexLength)
        {
            return false;
        }

        foreach (var c in hex)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        var presented = Convert.FromHexString(hex);
        var expected = ComputeMac(secret, body, profile.MacInput == InboundWebhookMacInput.TimestampDotBody ? timestamp : null);
        return CryptographicOperations.FixedTimeEquals(presented, expected);
    }

    private async ValueTask<InboundWebhookVerification> CheckReplayAsync(
        InboundWebhookProfile profile, ReadOnlyMemory<byte> body, string? deliveryId, CancellationToken ct)
    {
        if (replayStore is null)
        {
            return new(InboundWebhookOutcome.Unavailable, "REPLAY_STORE");
        }

        var key = profile.EffectiveReplayKeyPrefix + (deliveryId ?? Convert.ToHexStringLower(SHA256.HashData(body.Span)));
        long? seen;
        try
        {
            seen = await replayStore.IncrementAsync(key, 1, profile.ReplayWindow, ct).ConfigureAwait(false);
        }
        catch (ClusterStateUnavailableException)
        {
            return new(InboundWebhookOutcome.Unavailable, "REPLAY_STORE");
        }

        return seen switch
        {
            null => new(InboundWebhookOutcome.Unavailable, "REPLAY_STORE"),
            > 1 => new(InboundWebhookOutcome.Duplicate, "REPLAY"),
            _ => new(InboundWebhookOutcome.Verified, "OK")
        };
    }
}
