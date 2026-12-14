namespace Autheris.Application.Webhooks;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Lazy re-wrap of protected webhook values written before the single-domain conversion: a caller that has just unprotected a legacy
/// value protects the plaintext again under the current format and persists it with a compare-and-set, so legacy values disappear over
/// time. Best effort: a failure is logged without secret material and never blocks the delivery that triggered it.
/// </summary>
public static class WebhookSecretRewrap
{
    /// <summary>Prefix of values protected under the current format.</summary>
    public const string CurrentPrefix = "enc:v2:";

    /// <summary>Prefix of values protected before the single-domain conversion.</summary>
    public const string LegacyPrefix = "enc:v1:";

    /// <summary>True for a value in the current or the legacy protected format (as opposed to a plaintext value).</summary>
    public static bool IsProtectedValue(string? value) =>
        value is not null
        && (value.StartsWith(CurrentPrefix, StringComparison.Ordinal) || value.StartsWith(LegacyPrefix, StringComparison.Ordinal));

    /// <summary>
    /// Re-wraps <paramref name="storedValue"/> when the protector reports it as legacy. <paramref name="persist"/> receives the new
    /// protected value and returns <c>false</c> when the stored row changed meanwhile or the store cannot persist it.
    /// </summary>
    /// <returns><c>true</c> when a new value was persisted.</returns>
    public static async ValueTask<bool> TryRewrapAsync(
        IWebhookSecretProtector protector,
        string subscriptionId,
        string? storedValue,
        string plaintext,
        Func<string, CancellationToken, ValueTask<bool>> persist,
        ILogger? logger,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(persist);

        if (!protector.IsLegacy(storedValue) || string.IsNullOrWhiteSpace(subscriptionId))
        {
            return false;
        }

        try
        {
            var rewrapped = protector.Protect(subscriptionId, plaintext);
            if (await persist(rewrapped, ct).ConfigureAwait(false))
            {
                logger?.LogInformation("Re-wrapped the legacy protected webhook value of subscription {SubscriptionId}.", subscriptionId);
                return true;
            }

            logger?.LogDebug("The legacy protected webhook value of subscription {SubscriptionId} was not re-wrapped (row changed or store read-only).", subscriptionId);
            return false;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger?.LogWarning(
                "Re-wrapping the legacy protected webhook value of subscription {SubscriptionId} failed ({ErrorType}); the legacy value stays readable.",
                subscriptionId, ex.GetType().Name);
            return false;
        }
    }
}
