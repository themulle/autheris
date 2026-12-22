namespace Autheris.Application.Products.Sync;

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;

public enum ProductSyncWebhookStatus { Accepted, Duplicate, BadRequest, TooLarge, Unauthorized, Unavailable }

/// <summary>The signed headers of a delivery; every value is untrusted until the signature has been verified.</summary>
public sealed record ProductSyncWebhookDelivery(string? Timestamp, string? DeliveryId, string? Signature);

/// <summary>
/// The signed webhook of the Git synchronisation. A delivery is verified by <see cref="InboundWebhookVerifier"/> before its body is parsed:
/// size cap, timestamp window, HMAC-SHA256 over <c>timestamp "." raw body</c> compared in constant time with the webhook secret, then a
/// replay cache on the digest of the signed <c>timestamp "." raw body</c>. An accepted delivery only records the trigger (audited); the
/// repository state itself arrives through the plan and apply routes of the sync identity.
/// </summary>
public sealed class ProductSyncWebhookService(
    IKeyVaultSecretProvider? secrets,
    IDistributedClusterStateProvider? state,
    IAuditWriter audit,
    TimeProvider? timeProvider = null)
{
    public const int MaxBodyBytes = 256 * 1024;
    public static readonly TimeSpan TimestampWindow = TimeSpan.FromMinutes(5);
    internal const string WebhookSecretRef = "products-sync-webhook";
    internal const string ReplayKeyPrefix = "products:sync:webhook:";
    internal const string RejectionKeyPrefix = "products:sync:webhook-rejected:";
    internal const int RejectionAuditWindowSeconds = 60;
    private const int MaxDeliveryIdLength = 100;
    private static readonly Sid WebhookActorSid = new("system:product-sync-webhook");

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly InboundWebhookVerifier _verifier = new(state, timeProvider);

    /// <summary>The secret reference of the webhook secret in the secret store.</summary>
    public static string SecretRef() => WebhookSecretRef;

    /// <summary>Computes the signature header value a sender must present.</summary>
    public static string Sign(ReadOnlySpan<byte> secret, string timestamp, ReadOnlySpan<byte> body) =>
        InboundWebhookVerifier.Sign(secret, body, timestamp);

    /// <summary>The verification rules of this webhook: signed timestamp, required delivery id and a replay window covering the timestamp window.</summary>
    public static readonly InboundWebhookProfile Profile = new()
    {
        Name = "product-sync",
        MaxBodyBytes = MaxBodyBytes,
        MacInput = InboundWebhookMacInput.TimestampDotBody,
        TimestampWindow = TimestampWindow,
        RequireDeliveryId = true,
        MaxDeliveryIdLength = MaxDeliveryIdLength,
        RequireSha256Prefix = true,
        ReplayWindow = TimestampWindow * 2 + TimeSpan.FromMinutes(1),
        ReplayKeyPrefix = ReplayKeyPrefix
    };

    public async Task<ProductSyncWebhookStatus> HandleAsync(
ReadOnlyMemory<byte> body, ProductSyncWebhookDelivery delivery, CancellationToken ct = default)
    {
        byte[] secret;
        try
        {
            secret = secrets?.GetSecretBytes(SecretRef()) ?? [];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            secret = [];
        }

        InboundWebhookVerification verification;
        try
        {
            verification = await _verifier.VerifyAsync(
                Profile,
                body,
                new InboundWebhookDelivery(delivery.Signature, Timestamp: delivery.Timestamp, DeliveryId: delivery.DeliveryId),
                secret,
                bypassSignature: false,
                ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }

        switch (verification.Outcome)
        {
            case InboundWebhookOutcome.TooLarge:
                return await RejectAsync(ProductSyncWebhookStatus.TooLarge, verification.Reason, ct).ConfigureAwait(false);
            case InboundWebhookOutcome.Unauthorized:
                return await RejectAsync(ProductSyncWebhookStatus.Unauthorized, verification.Reason, ct).ConfigureAwait(false);
            case InboundWebhookOutcome.Duplicate:
                return await RejectAsync(ProductSyncWebhookStatus.Duplicate, verification.Reason, ct).ConfigureAwait(false);
            case InboundWebhookOutcome.Unavailable:
                return ProductSyncWebhookStatus.Unavailable;
        }

        // Only a verified body is parsed.
        if (!TryParseBody(body.Span, out var commit))
        {
            return ProductSyncWebhookStatus.BadRequest;
        }

        try
        {
            await audit.RecordRequiredAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ProductSyncWebhookReceived,
                ActorSid = WebhookActorSid,
                TargetTable = "products.sync",
                Decision = "ALLOW",
                DetailsJson = JsonSerializer.Serialize(new { delivery = delivery.DeliveryId, commit }),
                OccurredAt = _time.GetUtcNow()
            }, ct).ConfigureAwait(false);
        }
        catch
        {
            // The delivery was not processed: its replay key is released so the provider's retry is processed instead of being answered as a duplicate.
            await ReleaseReplayBestEffortAsync(body, delivery).ConfigureAwait(false);
            throw;
        }

        return ProductSyncWebhookStatus.Accepted;
    }

    /// <summary>Releases the replay key of a verified delivery that was not processed; a failed release never hides the original failure.</summary>
    private async Task ReleaseReplayBestEffortAsync(ReadOnlyMemory<byte> body, ProductSyncWebhookDelivery delivery)
    {
        try
        {
            await _verifier.ReleaseReplayAsync(
                Profile,
                body,
                new InboundWebhookDelivery(delivery.Signature, Timestamp: delivery.Timestamp, DeliveryId: delivery.DeliveryId),
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // best effort: the retry is then answered as a duplicate until the replay window ends
        }
    }

    /// <summary>Parses a verified body: false when it is not a bounded JSON object; the commit id is hex only and bounded, otherwise null.</summary>
    private static bool TryParseBody(ReadOnlySpan<byte> body, out string? commit)
    {
        commit = null;
        try
        {
            using var doc = JsonDocument.Parse(body.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (var key in new[] { "commit", "after" })
            {
                if (doc.RootElement.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String &&
                    value.GetString() is { Length: >= 7 and <= 64 } id && IsHex(id))
                {
                    commit = id;
                    break;
                }
            }

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool IsHex(string value)
    {
        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Rejected deliveries are anonymous input, so their audit rows are throttled: the first rejection of a minute is audited and
    /// carries the number of rejections the previous minute suppressed. Without a reachable counter every rejection is audited (never silent).
    /// </summary>
    private async Task<(bool Audit, long Suppressed)> ShouldAuditRejectionAsync(CancellationToken ct)
    {
        if (state is null)
        {
            return (true, 0);
        }

        try
        {
            var minute = _time.GetUtcNow().ToUnixTimeSeconds() / RejectionAuditWindowSeconds;
            var prefix = RejectionKeyPrefix;
            var ttl = TimeSpan.FromSeconds(RejectionAuditWindowSeconds * 3);
            var count = await state.IncrementAsync(prefix + minute, 1, ttl, ct).ConfigureAwait(false);
            if (count is null)
            {
                return (true, 0);
            }

            if (count > 1)
            {
                return (false, 0);
            }

            var previous = await state.IncrementAsync(prefix + (minute - 1), 0, ttl, ct).ConfigureAwait(false);
            return (true, Math.Max(0, (previous ?? 0) - 1));
        }
        catch (ClusterStateUnavailableException)
        {
            return (true, 0);
        }
    }

    private async Task<ProductSyncWebhookStatus> RejectAsync(ProductSyncWebhookStatus status, string reason, CancellationToken ct)
    {
        try
        {
            var (write, suppressed) = await ShouldAuditRejectionAsync(ct).ConfigureAwait(false);
            if (!write)
            {
                return status;
            }

            await audit.RecordBestEffortAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ProductSyncWebhookRejected,
                ActorSid = WebhookActorSid,
                TargetTable = "products.sync",
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new { reason, suppressedPreviousWindow = suppressed }),
                OccurredAt = _time.GetUtcNow()
            }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            // a rejected delivery stays rejected when its best-effort audit fails
        }

        return status;
    }
}
