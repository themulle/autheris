using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Hosting;

public sealed class TrafficDrainController : ITrafficDrainController
{
    private volatile bool _isDraining;
    private int _activeQueryCount;
    private readonly TaskCompletionSource _drainCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool IsDraining => _isDraining;
    public int ActiveQueryCount => Volatile.Read(ref _activeQueryCount);

    public void InitiateGracefulShutdown()
    {
        _isDraining = true;
    }

    public void MarkCompleted()
    {
        _drainCompleted.TrySetResult();
    }

    public IDisposable TrackQuery()
    {
        Interlocked.Increment(ref _activeQueryCount);
        return new QueryScope(this);
    }

    public async Task WaitForCompletionAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (Volatile.Read(ref _activeQueryCount) > 0 && DateTimeOffset.UtcNow < deadline && !cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }
    }

    public Task WaitForCompletionAsync() => _drainCompleted.Task;

    private sealed class QueryScope(TrafficDrainController controller) : IDisposable
    {
        private int _disposed;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Interlocked.Decrement(ref controller._activeQueryCount);
            }
        }
    }
}

/// <summary>
/// Draining starts in <see cref="StoppingAsync"/>, which runs before any hosted service (the web server included) is stopped, so
/// <c>/health/ready</c> answers 503 and the drain delay elapses while the listener still accepts connections.
/// </summary>
public sealed class TrafficDrainHostedService : IHostedService, IHostedLifecycleService
{
    private readonly ITrafficDrainController _controller;
    private readonly HighAvailabilityOptions _haOptions;
    private readonly ILogger<TrafficDrainHostedService> _logger;
    private readonly IHostApplicationLifetime _lifetime;

    public TrafficDrainHostedService(
        ITrafficDrainController controller,
        IOptions<GatewayOptions> options,
        ILogger<TrafficDrainHostedService> logger,
        IHostApplicationLifetime lifetime)
    {
        _controller = controller;
        _haOptions = options.Value.HighAvailability;
        _logger = logger;
        _lifetime = lifetime;
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("TrafficDrainHostedService started. Node is ready for traffic.");
        return Task.CompletedTask;
    }

    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task StoppingAsync(CancellationToken cancellationToken)
    {
        _logger.LogWarning("NF-HA-01 Graceful shutdown initiated. Phase 1: status set to Draining.");
        _controller.InitiateGracefulShutdown();

        _logger.LogWarning("NF-HA-01 Phase 2: /health/ready now returns HTTP 503.");

        // Phase 3: Drain buffer for load balancer deregistration
        var drainDelay = TimeSpan.FromSeconds(_haOptions.DrainDelaySeconds);
        _logger.LogInformation("NF-HA-01 Phase 3: Waiting {Delay}s for load balancer propagation.", drainDelay.TotalSeconds);
        try
        {
            await Task.Delay(drainDelay, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("Drain buffer canceled by CancellationToken.");
        }
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("NF-HA-01 Phase 4 & 5: Kestrel is closing keep-alive connections and waiting for in-flight GraphQL queries (timeout: {Timeout}s).", _haOptions.QueryTimeoutSeconds);

        var queryTimeout = TimeSpan.FromSeconds(_haOptions.ShutdownTimeoutSeconds > 0 ? _haOptions.ShutdownTimeoutSeconds : _haOptions.QueryTimeoutSeconds);
        try
        {
            await _controller.WaitForCompletionAsync(queryTimeout, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning("Waiting for in-flight queries was canceled by the cancellation token.");
        }

        _controller.MarkCompleted();
        _logger.LogInformation("NF-HA-01 Phase 6: Graceful shutdown completed successfully.");
    }
}
