namespace Autheris.Application.Webhooks;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.Events.Interfaces;
using Autheris.Application.Events.Services;
using Autheris.Application.Security;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>What happens to a queued event now: the body to send, or the code of the refusal.</summary>
/// <param name="ErrorCode">Null to deliver.</param>
/// <param name="Temporary">The question could not be answered; a later attempt asks it again.</param>
public readonly record struct QueuedEventVerdict(string PayloadJson, string? ErrorCode = null, bool Temporary = false);

/// <summary>
/// Checks a queued change event with the decision of now before each delivery attempt. Unchanged policy: the stored body. Changed policy: the current
/// levels and masks are applied to the stored values, or the event is refused. The decision for a subscription and table is kept for
/// <see cref="DecisionLifetime"/>, so many events of one subscriber cost one decision.
/// </summary>
public sealed class QueuedCdcEventAuthorizer(
    ICloudEventSubscriptionStore subscriptions,
    IServiceScopeFactory scopes,
    IOptionsMonitor<CdcWebhooksOptions> options,
    IOptions<GatewayOptions> gatewayOptions,
    TimeProvider time,
    ILogger<QueuedCdcEventAuthorizer> logger)
{
    internal static readonly TimeSpan DecisionLifetime = TimeSpan.FromSeconds(5);

    private const string SourcePrefix = "/autheris/cdc/";
    private const int MaxKeptDecisions = 1024;

    private readonly CdcCreatorIdentityResolver _creators = new(time, logger);
    private readonly ConcurrentDictionary<(string Subscription, TableIdentifier Table), Decision> _decisions = new();

    private sealed record Decision(DateTimeOffset MadeAt, QueuedEventPolicy? Policy, bool Temporary);

    public async ValueTask<QueuedEventVerdict> CheckAsync(WebhookOutboxMessage message, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(message);
        var (payload, stamp) = QueuedEventStamp.Detach(message.PayloadJson);
        try
        {
            if (TableOf(message.EventSource) is not { } table || JsonNode.Parse(payload) is not JsonObject envelope || envelope["data"] is not JsonObject data)
            {
                return new QueuedEventVerdict(payload, WebhookDeliveryErrorCodes.AccessRevoked);
            }

            var values = data.ToDictionary(static p => p.Key, static p => ValueOf(p.Value), StringComparer.OrdinalIgnoreCase);
            var decision = await DecideAsync(message.SubscriptionId, table, [.. values.Keys], ct).ConfigureAwait(false);
            if (decision.Policy is null)
            {
                return Refused(payload, decision.Temporary);
            }

            var judged = decision.Policy.Judge(stamp, values);
            if (judged.IsMaskUnknown)
            {
                return new QueuedEventVerdict(payload, WebhookDeliveryErrorCodes.MaskUnknown);
            }

            if (!judged.IsAllowed || judged.MaskedPayload is not { Count: > 0 } allowed)
            {
                return Refused(payload, judged.IsUnavailable);
            }

            if (ReferenceEquals(allowed, values))
            {
                return new QueuedEventVerdict(payload);
            }

            envelope["data"] = new JsonObject(allowed.Select(p => KeyValuePair.Create(
                p.Key, ReferenceEquals(p.Value, values[p.Key]) ? data[p.Key]?.DeepClone() : JsonSerializer.SerializeToNode(p.Value))));
            return new QueuedEventVerdict(envelope.ToJsonString());
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Type only: the message of the exception can carry a value of the event.
            logger.LogWarning("A queued change event could not be checked ({ErrorType}); it is tried again.", ex.GetType().Name);
            return Refused(payload, temporary: true);
        }
    }

    private static QueuedEventVerdict Refused(string payload, bool temporary) =>
        new(payload, temporary ? WebhookDeliveryErrorCodes.AccessUndecided : WebhookDeliveryErrorCodes.AccessRevoked, temporary);

    private async ValueTask<Decision> DecideAsync(string subscriptionId, TableIdentifier table, IReadOnlyCollection<string> columns, CancellationToken ct)
    {
        var madeAt = time.GetUtcNow();
        if (_decisions.TryGetValue((subscriptionId, table), out var kept) && madeAt - kept.MadeAt < DecisionLifetime && madeAt >= kept.MadeAt)
        {
            return kept;
        }

        var (policy, temporary) = await AskAsync(subscriptionId, table, columns, ct).ConfigureAwait(false);
        if (_decisions.Count >= MaxKeptDecisions)
        {
            _decisions.Clear();
        }

        return _decisions[(subscriptionId, table)] = new Decision(madeAt, policy, temporary);
    }

    private async ValueTask<(QueuedEventPolicy? Policy, bool Temporary)> AskAsync(string subscriptionId, TableIdentifier table, IReadOnlyCollection<string> columns, CancellationToken ct)
    {
        if (await subscriptions.GetSubscriptionAsync(subscriptionId, ct).ConfigureAwait(false) is not { } subscription
            || CdcSubscriptionPrincipal.Evaluate(subscription, time, options.CurrentValue, out var snapshot) != CdcSnapshotDenial.None || snapshot is null)
        {
            return (null, false);
        }

        await using var scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetService<IIngressTransportContext>()?.Set(DataSourceTransportFlags.Rest);
        if (HitLStepUpStreamFilter.IsEnabled(gatewayOptions.Value)
            && await HitLStepUpStreamFilter.IsBlockedAsync(scope.ServiceProvider.GetService<IHitLStepUpEnforcer>(), table, logger, ct).ConfigureAwait(false))
        {
            return (null, true); // also the answer when the table could not be classified, so a later attempt asks again
        }

        var (principal, dropReason) = await _creators.ResolveAsync(subscription, scope.ServiceProvider, options.CurrentValue, snapshot, ct).ConfigureAwait(false);
        return principal is null
            ? (null, CdcCreatorIdentityResolver.IsTemporary(dropReason))
            : (await scope.ServiceProvider.GetRequiredService<IQueuedEventPolicyEnforcer>().ResolveAsync(table, columns, principal, ct).ConfigureAwait(false), false);
    }

    private static TableIdentifier? TableOf(string source) =>
        source.StartsWith(SourcePrefix, StringComparison.Ordinal) && source[SourcePrefix.Length..].Split('/') is [var domain, var schema, var name]
        && TableIdentifier.TryCreate(domain, schema, name, out var table) ? table : null;

    /// <summary>A scalar as the masks and the row policy read it; anything else stays what it is.</summary>
    private static object? ValueOf(JsonNode? node) => node is not JsonValue value ? node
        : value.TryGetValue<string>(out var text) ? text
        : value.TryGetValue<bool>(out var flag) ? flag
        : value.TryGetValue<long>(out var whole) ? whole
        : value.TryGetValue<decimal>(out var number) ? number
        : node;
}
