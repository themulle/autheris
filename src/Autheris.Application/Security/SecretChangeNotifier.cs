namespace Autheris.Application.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>#1936: a cache that holds secret values or credentials derived from them (resolved values, OAuth2 tokens).</summary>
public interface ISecretChangeListener
{
    /// <summary>Drops everything derived from <paramref name="secretRef"/> (a canonical reference).</summary>
    void OnSecretChanged(string secretRef);

    /// <summary>Drops everything (a lost invalidation cannot be ruled out, for example after a broker reconnect).</summary>
    void OnAllSecretsChanged();
}

/// <summary>#1936: announces a changed secret to this replica's caches and, through the shared event bus, to every other replica.</summary>
public interface ISecretChangeNotifier
{
    /// <summary>Invalidates <paramref name="secretRef"/> locally at once and publishes it to the other replicas (best effort).</summary>
    Task PublishAsync(string secretRef, CancellationToken ct = default);
}

/// <summary>
/// #1936: the secret invalidation fan-out. A change is applied to the local listeners first and then published on
/// <see cref="InvalidationChannel"/> (Redis when shared state is enabled, in-process otherwise). Messages carry the reference only, never a
/// value. A lost message is bounded by the listeners' own cache lifetimes; a restored broker connection drops every cached entry.
/// </summary>
public sealed class SecretChangeNotifier(
    IEnumerable<ISecretChangeListener> listeners,
    IEventBus eventBus,
    ILogger<SecretChangeNotifier> logger) : ISecretChangeNotifier, IHostedService, IDisposable
{
    private readonly IEventBus _eventBus = eventBus ?? throw new ArgumentNullException(nameof(eventBus));
    private readonly ILogger _logger = logger ?? throw new ArgumentNullException(nameof(logger));

    /// <summary>Cluster channel carrying changed secret references.</summary>
    public const string InvalidationChannel = "autheris:secrets:invalidate";

    private const int MaxReferenceLength = DatasourceSecretRefPolicy.MaxRefLength;

    private readonly IReadOnlyList<ISecretChangeListener> _listeners = (listeners ?? []).ToList();
    private IDisposable? _subscription;
    private int _started;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _started, 1) == 0)
        {
            _eventBus.ConnectionRestored += OnConnectionRestored;
            _subscription = _eventBus.Subscribe<string>(InvalidationChannel, OnPeerMessageAsync);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        Dispose();
        return Task.CompletedTask;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _started, 0) == 1)
        {
            _eventBus.ConnectionRestored -= OnConnectionRestored;
        }

        Interlocked.Exchange(ref _subscription, null)?.Dispose();
    }

    public async Task PublishAsync(string secretRef, CancellationToken ct = default)
    {
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out var canonical))
        {
            throw new ArgumentException("The secret reference is not a valid canonical reference.", nameof(secretRef));
        }

        Apply(canonical);
        try
        {
            await _eventBus.PublishAsync(InvalidationChannel, canonical, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Publishing a secret invalidation failed ({ExceptionType}); other replicas pick the change up within their cache lifetime.", ex.GetType().Name);
        }
    }

    private Task OnPeerMessageAsync(string? message)
    {
        // a malformed message is never trusted as a reference; it drops every cached entry instead (fail safe).
        if (message is null || message.Length > MaxReferenceLength || !DatasourceSecretRefPolicy.TryCanonicalize(message, out var canonical))
        {
            ApplyAll();
            return Task.CompletedTask;
        }

        Apply(canonical);
        return Task.CompletedTask;
    }

    private void OnConnectionRestored() => ApplyAll();

    private void Apply(string canonical)
    {
        foreach (var listener in _listeners)
        {
            try
            {
                listener.OnSecretChanged(canonical);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("A secret cache failed to drop a changed entry ({Listener}, {ExceptionType}); clearing it.", listener.GetType().Name, ex.GetType().Name);
                TryClear(listener);
            }
        }
    }

    private void ApplyAll()
    {
        foreach (var listener in _listeners)
        {
            TryClear(listener);
        }
    }

    private void TryClear(ISecretChangeListener listener)
    {
        try
        {
            listener.OnAllSecretsChanged();
        }
        catch (Exception ex)
        {
            _logger.LogError("A secret cache failed to clear ({Listener}, {ExceptionType}); its entries expire by their lifetime.", listener.GetType().Name, ex.GetType().Name);
        }
    }
}
