namespace Autheris.Infrastructure.Plugins;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Enforces per-plugin concurrency bulkheads, offloads plugin execution onto the thread pool so synchronously
/// blocking plugins cannot starve request threads past their timeout, and tracks abandoned calls to fail closed
/// when a plugin keeps stalling.
/// </summary>
internal sealed class PluginExecutionBulkhead : IDisposable
{
    internal const int DefaultMaxConcurrencyPerPlugin = 16;
    internal const int DefaultMaxAbandonedCallsPerPlugin = 4;

    private const int StateRunning = 0;
    private const int StateCompleted = 1;
    private const int StateAbandoned = 2;

    internal sealed class PluginSlot(int maxConcurrency) : IDisposable
    {
        public readonly SemaphoreSlim Bulkhead = new(maxConcurrency, maxConcurrency);
        public int AbandonedCount;

        public void Dispose() => Bulkhead.Dispose();
    }

    private readonly int _maxConcurrencyPerPlugin;
    private readonly int _maxAbandonedCallsPerPlugin;
    private readonly ConcurrentDictionary<string, PluginSlot> _slots = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _disposed;

    public PluginExecutionBulkhead(
        int maxConcurrencyPerPlugin = DefaultMaxConcurrencyPerPlugin,
        int maxAbandonedCallsPerPlugin = DefaultMaxAbandonedCallsPerPlugin)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxConcurrencyPerPlugin);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAbandonedCallsPerPlugin);
        _maxConcurrencyPerPlugin = maxConcurrencyPerPlugin;
        _maxAbandonedCallsPerPlugin = maxAbandonedCallsPerPlugin;
    }

    public bool TryEnter(string pluginKey, out PluginSlot slot, out bool circuitOpen)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pluginKey);

        slot = _slots.GetOrAdd(pluginKey, static (_, max) => new PluginSlot(max), _maxConcurrencyPerPlugin);
        if (_disposed || Volatile.Read(ref slot.AbandonedCount) >= _maxAbandonedCallsPerPlugin)
        {
            circuitOpen = true;
            return false;
        }

        try
        {
            if (!slot.Bulkhead.Wait(0))
            {
                circuitOpen = false;
                return false;
            }
        }
        catch (ObjectDisposedException)
        {
            circuitOpen = true;
            return false;
        }

        // Re-check after acquiring the slot to avoid racing past the threshold under concurrent timeouts.
        if (_disposed || Volatile.Read(ref slot.AbandonedCount) >= _maxAbandonedCallsPerPlugin)
        {
            ReleaseSafely(slot);
            circuitOpen = true;
            return false;
        }

        circuitOpen = false;
        return true;
    }

    public int GetAbandonedCount(string pluginKey) =>
        _slots.TryGetValue(pluginKey, out var slot) ? Volatile.Read(ref slot.AbandonedCount) : 0;

    public async ValueTask<TResult> ExecuteOffloadedAsync<TResult>(
        PluginSlot slot,
        TimeSpan timeout,
        TimeProvider timeProvider,
        Func<CancellationToken, ValueTask<TResult>> invocation,
        CancellationToken callerCt,
        Action? onFinally = null)
    {
        ArgumentNullException.ThrowIfNull(slot);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(invocation);

        var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        if (timeout > TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan)
        {
            linkedCts.CancelAfter(timeout);
        }
        else if (timeout <= TimeSpan.Zero)
        {
            linkedCts.Cancel();
        }

        int callState = StateRunning;
        var ctsLock = new object();
        bool ctsDisposed = false;

        void CancelLinkedSafely()
        {
            lock (ctsLock)
            {
                if (!ctsDisposed)
                {
                    try
                    {
                        linkedCts.Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }
        }

        Task<TResult> task;
        try
        {
            task = Task.Run(async () =>
            {
                try
                {
                    return await invocation(linkedCts.Token).ConfigureAwait(false);
                }
                finally
                {
                    try
                    {
                        onFinally?.Invoke();
                    }
                    finally
                    {
                        ReleaseSafely(slot);
                        lock (ctsLock)
                        {
                            ctsDisposed = true;
                            linkedCts.Dispose();
                        }

                        if (Interlocked.CompareExchange(ref callState, StateCompleted, StateRunning) != StateRunning)
                        {
                            Interlocked.Decrement(ref slot.AbandonedCount);
                        }
                    }
                }
            }, CancellationToken.None);
        }
        catch
        {
            try
            {
                onFinally?.Invoke();
            }
            finally
            {
                ReleaseSafely(slot);
                lock (ctsLock)
                {
                    ctsDisposed = true;
                    linkedCts.Dispose();
                }
            }

            throw;
        }

        try
        {
            return await task.WaitAsync(timeout, timeProvider, callerCt).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            CancelLinkedSafely();
            ObserveFaults(task);
            MarkAbandoned(slot, ref callState);
            throw;
        }
        catch (OperationCanceledException)
        {
            CancelLinkedSafely();
            ObserveFaults(task);
            MarkAbandoned(slot, ref callState);
            throw;
        }
    }

    private static void MarkAbandoned(PluginSlot slot, ref int callState)
    {
        Interlocked.Increment(ref slot.AbandonedCount);
        if (Interlocked.CompareExchange(ref callState, StateAbandoned, StateRunning) != StateRunning)
        {
            Interlocked.Decrement(ref slot.AbandonedCount);
        }
    }

    private static void ObserveFaults<TResult>(Task<TResult> task)
    {
        if (task.IsCompleted)
        {
            if (task.IsFaulted)
            {
                _ = task.Exception;
            }

            return;
        }

        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static void ReleaseSafely(PluginSlot slot)
    {
        try
        {
            slot.Bulkhead.Release();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (var slot in _slots.Values)
        {
            slot.Dispose();
        }

        _slots.Clear();
    }
}
