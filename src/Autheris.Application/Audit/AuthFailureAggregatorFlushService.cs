using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Hosting;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Application.Audit;

/// <summary>
/// Writes the counted authentication failures, rate-limit hits and endpoint denials to the audit log
/// once per interval and a final time on shutdown.
/// </summary>
[HostedServiceCoordination(HostedServiceCoordinationMode.PerNode, "Flushes each node's in-memory authentication failure counters to the audit log.")]
public sealed class AuthFailureAggregatorFlushService : BackgroundService
{
    public static readonly TimeSpan FlushInterval = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan ShutdownFlushTimeout = TimeSpan.FromSeconds(10);

    private readonly IAuthFailureAggregator _aggregator;
    private readonly ILogger<AuthFailureAggregatorFlushService> _logger;
    private readonly TimeProvider _timeProvider;

    public AuthFailureAggregatorFlushService(
        IAuthFailureAggregator aggregator,
        ILogger<AuthFailureAggregatorFlushService> logger,
        TimeProvider? timeProvider = null)
    {
        _aggregator = aggregator ?? throw new ArgumentNullException(nameof(aggregator));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(FlushInterval, _timeProvider);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await FlushQuietlyAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutdown: the final flush runs in StopAsync.
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(ShutdownFlushTimeout);
        await FlushQuietlyAsync(cts.Token).ConfigureAwait(false);
    }

    private async Task FlushQuietlyAsync(CancellationToken ct)
    {
        try
        {
            await _aggregator.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Flushing authentication failure counters failed: {Message}", ex.Message);
        }
    }
}
