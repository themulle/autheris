namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

/// <summary>
/// Runs async jobs in parallel: at most <c>maxConcurrent</c> overall. Jobs wait in a FIFO queue. A freed slot always goes back to the
/// dispatch loop, which files all readable work and then serves the queue. A finished job releases its count and its global slot;
/// nothing is handed over.
/// </summary>
internal sealed class AsyncJobScheduler : IDisposable
{
    private static readonly Meter Meter = new("Autheris.AsyncJobs");
    private static readonly UpDownCounter<long> RunningGauge = Meter.CreateUpDownCounter<long>("autheris.asyncjobs.running", description: "Async jobs currently executing on this node.");
    private static readonly UpDownCounter<long> PendingGauge = Meter.CreateUpDownCounter<long>("autheris.asyncjobs.pending", description: "Async jobs waiting for a slot on this node.");
    private static readonly Counter<long> DiscardedCounter = Meter.CreateCounter<long>("autheris.asyncjobs.discarded", description: "Async jobs cancelled before start because the node shut down.");

    private readonly Func<AsyncJobExecutionItem, CancellationToken, Task> _run;
    private readonly Func<AsyncJobExecutionItem, Task>? _onDiscard;
    private readonly Func<bool>? _canDequeue;
    private readonly ILogger _logger;
    private readonly SemaphoreSlim _global;
    private readonly object _gate = new();
    private readonly Queue<AsyncJobExecutionItem> _pending = new();
    private readonly HashSet<Task> _tracked = [];
    private TaskCompletionSource _eligible = NewSignal();

    public AsyncJobScheduler(
        int maxConcurrent,
        Func<AsyncJobExecutionItem, CancellationToken, Task> run,
        ILogger logger,
        Func<AsyncJobExecutionItem, Task>? onDiscard = null,
        Func<bool>? canDequeue = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConcurrent, 1);
        ArgumentNullException.ThrowIfNull(run);
        ArgumentNullException.ThrowIfNull(logger);
        _global = new SemaphoreSlim(maxConcurrent, maxConcurrent);
        _run = run;
        _logger = logger;
        _onDiscard = onDiscard;
        _canDequeue = canDequeue;
    }

    public void Dispose() => _global.Dispose();

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    public async Task RunAsync(ChannelReader<AsyncJobExecutionItem> reader, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(reader);
        var disabledStop = false;
        try
        {
            while (true)
            {
                if (_canDequeue is not null && !_canDequeue())
                {
                    disabledStop = true;
                    return;
                }

                await _global.WaitAsync(ct).ConfigureAwait(false);
                AsyncJobExecutionItem? item;
                try
                {
                    item = await NextItemAsync(reader, ct).ConfigureAwait(false);
                }
                catch
                {
                    _global.Release();
                    throw;
                }

                if (item is null)
                {
                    _global.Release();
                    if (_canDequeue is not null && !_canDequeue())
                    {
                        disabledStop = true;
                    }
                    return;
                }

                Start(item, ct);
            }
        }
        catch (OperationCanceledException)
        {
            _logger.LogDebug("Async job scheduler stopping.");
        }
        finally
        {
            await DrainAsync(disabledStop ? Channel.CreateBounded<AsyncJobExecutionItem>(1).Reader : reader, !disabledStop && ct.IsCancellationRequested).ConfigureAwait(false);
        }
    }

    /// <summary>With a global slot held: files new channel work, then serves the queue in FIFO order; null when the channel is done and nothing waits.</summary>
    private async Task<AsyncJobExecutionItem?> NextItemAsync(ChannelReader<AsyncJobExecutionItem> reader, CancellationToken ct)
    {
        var channelDone = false;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            if (_canDequeue is not null && !_canDequeue())
            {
                return null;
            }
            Task eligible;
            lock (_gate)
            {
                // Everything readable is filed first, then the oldest waiting item gets the slot.
                while (reader.TryRead(out var fresh))
                {
                    Enqueue(fresh);
                }

                var waiting = TakePending();
                if (waiting is not null)
                {
                    return waiting;
                }

                if (channelDone && _pending.Count == 0)
                {
                    return null;
                }

                eligible = _eligible.Task;
            }

            if (channelDone)
            {
                await eligible.WaitAsync(ct).ConfigureAwait(false);
                continue;
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var readable = reader.WaitToReadAsync(linked.Token).AsTask();
            var first = await Task.WhenAny(readable, eligible).ConfigureAwait(false);
            await linked.CancelAsync().ConfigureAwait(false);
            if (first == readable)
            {
                try
                {
                    channelDone = !await readable.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                }
            }
            else
            {
                try { await readable.ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
        }
    }

    private void Enqueue(AsyncJobExecutionItem item)
    {
        _pending.Enqueue(item);
        PendingGauge.Add(1);
    }

    /// <summary>Takes the oldest waiting item (caller holds the lock and a global slot).</summary>
    private AsyncJobExecutionItem? TakePending()
    {
        if (!_pending.TryDequeue(out var item))
        {
            return null;
        }

        PendingGauge.Add(-1);
        return item;
    }

    private void Start(AsyncJobExecutionItem item, CancellationToken ct)
    {
        RunningGauge.Add(1);
        lock (_gate)
        {
            var task = Task.Run(() => RunTrackedAsync(item, ct), CancellationToken.None);
            _tracked.Add(task);
            _ = task.ContinueWith(t => { lock (_gate) { _tracked.Remove(t); } }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }

    private async Task RunTrackedAsync(AsyncJobExecutionItem item, CancellationToken ct)
    {
        try
        {
            await _run(item, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _logger.LogDebug("Async job {JobId} cancelled by shutdown.", item.Job.JobId);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Async job {JobId} failed in the scheduler.", item.Job.JobId);
        }
        finally
        {
            RunningGauge.Add(-1);
            lock (_gate)
            {
                // Wake the dispatch loop if it is waiting for work.
                var signal = _eligible;
                _eligible = NewSignal();
                signal.TrySetResult();
            }

            _global.Release();
        }
    }

    private async Task DrainAsync(ChannelReader<AsyncJobExecutionItem> reader, bool shuttingDown)
    {
        Task[] tasks;
        lock (_gate)
        {
            tasks = [.. _tracked];
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);

        List<AsyncJobExecutionItem> discarded = [];
        lock (_gate)
        {
            discarded.AddRange(_pending);
            PendingGauge.Add(-_pending.Count);
            _pending.Clear();
            if (shuttingDown)
            {
                // Items still in the channel would be lost with the process: they are cancelled too.
                while (reader.TryRead(out var queued))
                {
                    discarded.Add(queued);
                }
            }
        }

        DiscardedCounter.Add(discarded.Count);
        if (_onDiscard is null)
        {
            return;
        }

        foreach (var item in discarded)
        {
            try
            {
                await _onDiscard(item).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not cancel queued async job {JobId} on shutdown.", item.Job.JobId);
            }
        }
    }
}
