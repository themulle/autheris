namespace Autheris.Application.Events.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// F-EVT-01: In-memory thread-safe store for outbound webhook subscriptions.
/// </summary>
public sealed class InMemoryCloudEventSubscriptionStore : ICloudEventSubscriptionStore
{
    private readonly ConcurrentDictionary<string, CloudEventWebhookSubscription> _subscriptions = new(StringComparer.Ordinal);

    public ValueTask RegisterSubscriptionAsync(CloudEventWebhookSubscription subscription, CancellationToken ct = default) =>
        RegisterSubscriptionAsync(subscription, ICloudEventSubscriptionStore.DefaultMaxSubscriptionsPerTenant, ct);

    public ValueTask RegisterSubscriptionAsync(CloudEventWebhookSubscription subscription, int maxSubscriptionsPerTenant, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentException.ThrowIfNullOrWhiteSpace(subscription.Id);

        lock (_subscriptions)
        {
            // SEC M-5: Unbounded in-memory subscription store DoS defense
            if (_subscriptions.Count >= maxSubscriptionsPerTenant && !_subscriptions.ContainsKey(subscription.Id))
            {
                throw new InvalidOperationException($"Maximum webhook subscriptions ({maxSubscriptionsPerTenant}) reached.");
            }

            _subscriptions[subscription.Id] = subscription;
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask<bool> RemoveSubscriptionAsync(string subscriptionId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        return ValueTask.FromResult(_subscriptions.TryRemove(subscriptionId, out _));
    }

    public ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> GetSubscriptionsAsync(
        string tableName,
        CdcOperation operation,
        CancellationToken ct = default)
    {
        if (TableIdentifier.TryParse(tableName, out var tid))
        {
            return GetSubscriptionsAsync(tid, operation, ct);
        }

        var matched = _subscriptions.Values.Where(s => CloudEventSubscriptionMatcher.Matches(s, tableName, operation)).ToList();
        return ValueTask.FromResult<IReadOnlyList<CloudEventWebhookSubscription>>(matched);
    }

    public ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> GetSubscriptionsAsync(
        TableIdentifier table,
        CdcOperation operation,
        CancellationToken ct = default)
    {
        var matched = _subscriptions.Values.Where(s => CloudEventSubscriptionMatcher.Matches(s, table, operation)).ToList();
        return ValueTask.FromResult<IReadOnlyList<CloudEventWebhookSubscription>>(matched);
    }

    public ValueTask<CloudEventWebhookSubscription?> GetSubscriptionAsync(string subscriptionId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);

        return _subscriptions.TryGetValue(subscriptionId, out var subscription)
            ? ValueTask.FromResult<CloudEventWebhookSubscription?>(subscription)
            : ValueTask.FromResult<CloudEventWebhookSubscription?>(null);
    }

    public ValueTask<IReadOnlyList<CloudEventWebhookSubscription>> ListSubscriptionsAsync(CancellationToken ct = default)
    {
        var list = _subscriptions.Values.ToList();
        return ValueTask.FromResult<IReadOnlyList<CloudEventWebhookSubscription>>(list);
    }
}
