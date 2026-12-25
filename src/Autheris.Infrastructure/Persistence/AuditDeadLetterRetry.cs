using System.Threading.Channels;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The waiting side of the audit processor. While the pipeline is faulted no entry is accepted, so the processor itself finds out when the store
/// is back: it replays the dead letters at an interval, and the first run that ends clears the fault. One run follows the start for what an
/// earlier process left.
/// </summary>
internal sealed class AuditDeadLetterRetry
{
    private const int BatchesPerRun = 100;
    private long _lastRunAt = Environment.TickCount64;
    private bool _replayed;

    internal TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>True when the channel has entries, false when it is completed.</summary>
    internal async Task<bool> WaitAsync(
        ChannelReader<AuditLogEntry> reader,
        Func<bool> isFaulted,
        Action clearFault,
        Func<int, CancellationToken, Task<int>> replayAsync,
        ILogger? logger,
        CancellationToken ct)
    {
        var pending = reader.WaitToReadAsync(ct).AsTask();
        while (isFaulted() || !_replayed)
        {
            var sinceLast = TimeSpan.FromMilliseconds(Environment.TickCount64 - _lastRunAt);
            if (sinceLast >= Interval)
            {
                await RunAsync(isFaulted, clearFault, replayAsync, logger, ct).ConfigureAwait(false);
                _lastRunAt = Environment.TickCount64;
                continue;
            }

            try
            {
                return await pending.WaitAsync(Interval - sinceLast, ct).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }

        return await pending.ConfigureAwait(false);
    }

    private async Task RunAsync(
        Func<bool> isFaulted, Action clearFault, Func<int, CancellationToken, Task<int>> replayAsync, ILogger? logger, CancellationToken ct)
    {
        try
        {
            while (await replayAsync(BatchesPerRun, ct).ConfigureAwait(false) == BatchesPerRun)
            {
            }

            _replayed = true;
            if (isFaulted())
            {
                clearFault();
                AuditSqlCore.LogPipelineRecovered(logger);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger?.LogWarning("Audit dead letters could not be replayed ({Reason}); the next attempt follows.", AuditDeadLetterSerializer.FormatSafeReason(ex));
        }
    }
}
