namespace Autheris.Application.Webhooks;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events;
using Autheris.Application.Security;
using Autheris.Domain.Events;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Hosted service that bridges the in-process event bus to the durable webhook outbox. The bus already queues per subscriber
/// (drop-oldest) and enforces a handler timeout (SR-M-13); the handler only awaits the enqueue, never an outbound HTTP call.
/// </summary>
public sealed class WebhookEventBridgeHostedService : IHostedService, IDisposable
{
    private readonly IGatewayEventBus _eventBus;
    private readonly IWebhookDispatcherService _webhookDispatcher;
    private readonly ILogger<WebhookEventBridgeHostedService> _logger;
    private readonly IOptions<GatewayOptions>? _options;
    private IDisposable? _subscription;

    public WebhookEventBridgeHostedService(
        IGatewayEventBus eventBus,
        IWebhookDispatcherService webhookDispatcher,
        ILogger<WebhookEventBridgeHostedService> logger,
        IOptions<GatewayOptions>? options = null)
    {
        _options = options;
        _eventBus = eventBus ?? throw new ArgumentNullException(nameof(eventBus));
        _webhookDispatcher = webhookDispatcher ?? throw new ArgumentNullException(nameof(webhookDispatcher));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Starting WebhookEventBridgeHostedService and subscribing to IGatewayEventBus");
        LogActiveSubscriptions();

        _subscription = _eventBus.Subscribe<IGatewayEvent>(async (@event, ct) =>
        {
            try
            {
                await _webhookDispatcher.DispatchEventAsync(@event, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Bus timeout or shutdown.
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    "Unexpected error in WebhookEventBridge for event {EventType} ({EventId}) ({ErrorType})",
                    @event.EventType, @event.EventId, ex.GetType().Name);
            }
        });

        return Task.CompletedTask;
    }

    /// <summary>
    /// Lists every active configured subscription with its filters. Subscriptions that were dormant before the single-domain conversion
    /// (no tenant and not cluster-wide) are live now and receive every matching governance event, so the operator sees each of them once.
    /// </summary>
    private void LogActiveSubscriptions()
    {
        var subscriptions = _options?.Value.Webhooks.Subscriptions;
        if (subscriptions is null)
        {
            return;
        }

        foreach (var subscription in subscriptions)
        {
            if (!subscription.IsActive)
            {
                continue;
            }

            _logger.LogInformation(
                "Webhook subscription {SubscriptionId} is active for {TargetUrl} with event filters [{EventFilters}]; platform events {PlatformEvents}.",
                subscription.Id,
                UrlRedactor.Redact(subscription.TargetUrl),
                subscription.EventFilters is { Count: > 0 } filters ? string.Join(", ", filters) : "*",
                subscription.IncludePlatformEvents ? "included" : "excluded");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        _subscription?.Dispose();
        _subscription = null;
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        _subscription?.Dispose();
        _subscription = null;
    }
}
