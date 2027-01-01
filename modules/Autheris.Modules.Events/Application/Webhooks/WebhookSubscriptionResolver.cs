namespace Autheris.Application.Webhooks;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Resolves target URL, secret and custom headers of a subscription at delivery time (the outbox row stores none of them).
/// The CloudEvent store is optional. A protected value written before the single-domain conversion is re-wrapped on read (best effort).
/// </summary>
public sealed class WebhookSubscriptionResolver(
    IOptions<GatewayOptions> options,
    IServiceProvider services,
    ILogger<WebhookSubscriptionResolver>? logger = null)
{
    /// <summary>Returns <c>null</c> when the subscription no longer exists (or cannot be looked up).</summary>
    public async ValueTask<ResolvedWebhookTarget?> ResolveAsync(WebhookOutboxMessage message, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(message);

        switch (message.Source)
        {
            case WebhookSubscriptionSource.Configured:
                var configured = options.Value.Webhooks.Subscriptions
                    .FirstOrDefault(s => string.Equals(s.Id, message.SubscriptionId, StringComparison.Ordinal));
                if (configured is null)
                {
                    return null;
                }

                if (!configured.IsActive)
                {
                    return new ResolvedWebhookTarget(configured.TargetUrl, configured.Secret, null, false);
                }

                // The subscription may have been re-bound since the row was queued: retries must never leave the filter the row was
                // matched under (fail closed, same as a missing subscription).
                return configured.MatchesEvent(message.EventType, PlatformEventTypes.IsPlatformEvent(message.EventType))
                    ? new ResolvedWebhookTarget(configured.TargetUrl, configured.Secret, null, true)
                    : null;

            case WebhookSubscriptionSource.CloudEvent:
                var store = services.GetService<ICloudEventSubscriptionStore>();
                if (store is null)
                {
                    return null;
                }

                var subscription = await store.GetSubscriptionAsync(message.SubscriptionId, ct).ConfigureAwait(false);
                if (subscription is null)
                {
                    return null;
                }

                var secret = UnprotectSecret(subscription, store);
                var (headers, headersJson) = UnprotectHeaders(subscription, store);
                await RewrapLegacyValuesAsync(subscription, store, secret, headersJson, ct).ConfigureAwait(false);
                return new ResolvedWebhookTarget(subscription.TargetUrl, secret, headers, subscription.IsEnabled);

            default:
                return null;
        }
    }

    /// <summary>Checks a queued event of a change subscription with the decision of now; an event of a configured subscription is delivered as it is.</summary>
    public ValueTask<QueuedEventVerdict> AuthorizeAsync(WebhookOutboxMessage message, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(message);
        return message.Source != WebhookSubscriptionSource.CloudEvent ? ValueTask.FromResult(new QueuedEventVerdict(message.PayloadJson))
            : services.GetService<QueuedCdcEventAuthorizer>() is { } authorizer ? authorizer.CheckAsync(message, ct)
            : ValueTask.FromResult(new QueuedEventVerdict(string.Empty, WebhookDeliveryErrorCodes.AccessUndecided, Temporary: true)); // change webhooks are switched off
    }

    /// <summary>
    /// Stored secrets are KEK-protected (<c>enc:v2:</c>, or <c>enc:v1:</c> from before the single-domain conversion). A protected value
    /// that cannot be unprotected throws (never signs with the ciphertext); the row's lease expires and the poison-attempt budget bounds
    /// the retries. A non-empty value without a prefix is accepted only from the in-memory (test) store; a durable store fails closed.
    /// </summary>
    private string UnprotectSecret(CloudEventWebhookSubscription subscription, ICloudEventSubscriptionStore store)
    {
        var stored = subscription.HmacSecret;
        if (string.IsNullOrEmpty(stored))
        {
            return string.Empty;
        }

        if (!WebhookSecretRewrap.IsProtectedValue(stored))
        {
            return store is InMemoryCloudEventSubscriptionStore
                ? stored
                : throw new WebhookSecretUnavailableException();
        }

        var protector = services.GetService<IWebhookSecretProtector>() ?? throw new WebhookSecretUnavailableException();
        return protector.Unprotect(subscription.Id, stored);
    }

    private (IReadOnlyDictionary<string, string>? Headers, string? PlaintextJson) UnprotectHeaders(
        CloudEventWebhookSubscription subscription,
        ICloudEventSubscriptionStore store)
    {
        if (subscription.CustomHeaders is null || subscription.CustomHeaders.Count == 0)
        {
            return (subscription.CustomHeaders, null);
        }

        if (!CdcCustomHeaders.IsProtected(subscription.CustomHeaders))
        {
            if (store is not InMemoryCloudEventSubscriptionStore)
            {
                throw new WebhookSecretUnavailableException();
            }

            return (subscription.CustomHeaders, null);
        }

        var protector = services.GetService<IWebhookSecretProtector>() ?? throw new WebhookSecretUnavailableException();
        var json = protector.Unprotect(subscription.Id, subscription.CustomHeaders[CdcCustomHeaders.ProtectedKey]);
        try
        {
            return (JsonSerializer.Deserialize<Dictionary<string, string>>(json), json);
        }
        catch (JsonException ex)
        {
            throw new WebhookSecretUnavailableException(ex);
        }
    }

    /// <summary>
    /// Replaces legacy protected values (secret and custom headers) with values protected under the current format. Runs only after both
    /// values were unprotected successfully; a failure is logged without secret material and never blocks the delivery.
    /// </summary>
    private async ValueTask RewrapLegacyValuesAsync(
        CloudEventWebhookSubscription subscription,
        ICloudEventSubscriptionStore store,
        string secret,
        string? headersJson,
        CancellationToken ct)
    {
        if (services.GetService<IWebhookSecretProtector>() is not { } protector)
        {
            return;
        }

        var storedSecret = subscription.HmacSecret;
        if (protector.IsLegacy(storedSecret))
        {
            await WebhookSecretRewrap.TryRewrapAsync(
                protector,
                subscription.Id,
                storedSecret,
                secret,
                (rewrapped, token) => store.ReplaceProtectedSecretAsync(subscription.Id, storedSecret, rewrapped, token),
                logger,
                ct).ConfigureAwait(false);
        }

        if (headersJson is not null
            && subscription.CustomHeaders is { } storedHeaders
            && protector.IsLegacy(storedHeaders[CdcCustomHeaders.ProtectedKey]))
        {
            await WebhookSecretRewrap.TryRewrapAsync(
                protector,
                subscription.Id,
                storedHeaders[CdcCustomHeaders.ProtectedKey],
                headersJson,
                (rewrapped, token) => store.ReplaceProtectedHeadersAsync(
                    subscription.Id,
                    storedHeaders,
                    new Dictionary<string, string>(StringComparer.Ordinal) { [CdcCustomHeaders.ProtectedKey] = rewrapped },
                    token),
                logger,
                ct).ConfigureAwait(false);
        }
    }
}
