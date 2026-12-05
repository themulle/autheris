namespace Autheris.Infrastructure.Plugins;

using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Enforces per-plugin concurrency bulkheads, offloads plugin execution onto the thread pool so synchronously
/// blocking plugins cannot starve request threads past their timeout, and tracks abandoned calls to fail closed
/// with time-based cooldown and single half-open recovery probing when a plugin keeps stalling.
/// </summary>
internal sealed class PluginExecutionBulkhead : IDisposable
{
    internal const int DefaultMaxConcurrencyPerPlugin = 16;
    internal const int DefaultMaxAbandonedCallsPerPlugin = 4;
    internal static readonly TimeSpan DefaultCircuitCooldown = TimeSpan.FromSeconds(30);

    private const int StateRunning = 0;
    private const int StateCompleted = 1;
    private const int StateAbandoned = 2;

    internal enum CircuitState
    {
        Closed = 0,
        Open = 1,
        HalfOpen = 2
    }

    internal sealed class PluginSlot(int maxConcurrency) : IDisposable
    {
        public readonly SemaphoreSlim Bulkhead = new(maxConcurrency, maxConcurrency);
        public readonly object StateLock = new();
        public int ActiveAbandonedCount;
        public int AbandonedSinceReset;
        public CircuitState State = CircuitState.Closed;
        public long OpenedTimestamp;

        public void Dispose() => Bulkhead.Dispose();
    }

    private readonly int _maxConcurrencyPerPlugin;
    private readonly int _maxAbandonedCallsPerPlugin;
    private readonly TimeSpan _circuitCooldown;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, PluginSlot> _slots = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _disposed;

    public PluginExecutionBulkhead(
        int maxConcurrencyPerPlugin = DefaultMaxConcurrencyPerPlugin,
        int maxAbandonedCallsPerPlugin = DefaultMaxAbandonedCallsPerPlugin,
        TimeSpan? circuitCooldown = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxConcurrencyPerPlugin);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAbandonedCallsPerPlugin);
        if (circuitCooldown.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(circuitCooldown.Value, TimeSpan.Zero);
        }

        _maxConcurrencyPerPlugin = maxConcurrencyPerPlugin;
        _maxAbandonedCallsPerPlugin = maxAbandonedCallsPerPlugin;
        _circuitCooldown = circuitCooldown ?? DefaultCircuitCooldown;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool TryEnter(string pluginKey, out PluginSlot slot, out bool circuitOpen) =>
        TryEnter(pluginKey, out slot, out circuitOpen, out _);

    public bool TryEnter(string pluginKey, out PluginSlot slot, out bool circuitOpen, out bool isHalfOpenProbe)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pluginKey);

        slot = _slots.GetOrAdd(pluginKey, static (_, max) => new PluginSlot(max), _maxConcurrencyPerPlugin);
        isHalfOpenProbe = false;

        lock (slot.StateLock)
        {
            if (_disposed)
            {
                circuitOpen = true;
                return false;
            }

            if (slot.State == CircuitState.Open)
            {
                if (_timeProvider.GetElapsedTime(slot.OpenedTimestamp) < _circuitCooldown)
                {
                    circuitOpen = true;
                    return false;
                }

                slot.State = CircuitState.HalfOpen;
                isHalfOpenProbe = true;
            }
            else if (slot.State == CircuitState.HalfOpen)
            {
                circuitOpen = true;
                return false;
            }
        }

        try
        {
            if (!slot.Bulkhead.Wait(0))
            {
                if (isHalfOpenProbe)
                {
                    RevertHalfOpenProbe(slot);
                    isHalfOpenProbe = false;
                }

                circuitOpen = false;
                return false;
            }
        }
        catch (ObjectDisposedException)
        {
            if (isHalfOpenProbe)
            {
                RevertHalfOpenProbe(slot);
                isHalfOpenProbe = false;
            }

            circuitOpen = true;
            return false;
        }

        lock (slot.StateLock)
        {
            if (_disposed || (!isHalfOpenProbe && slot.State != CircuitState.Closed))
            {
                ReleaseSafely(slot);
                if (isHalfOpenProbe && slot.State == CircuitState.HalfOpen)
                {
                    slot.State = CircuitState.Open;
                }

                isHalfOpenProbe = false;
                circuitOpen = true;
                return false;
            }
        }

        circuitOpen = false;
        return true;
    }

    public int GetAbandonedCount(string pluginKey)
    {
        if (!_slots.TryGetValue(pluginKey, out var slot))
        {
            return 0;
        }

        lock (slot.StateLock)
        {
            return slot.ActiveAbandonedCount;
        }
    }

    public async ValueTask<TResult> ExecuteOffloadedAsync<TResult>(
        PluginSlot slot,
        TimeSpan timeout,
        TimeProvider timeProvider,
        Func<CancellationToken, ValueTask<TResult>> invocation,
        CancellationToken callerCt,
        Action? onFinally = null,
        bool isHalfOpenProbe = false)
    {
        ArgumentNullException.ThrowIfNull(slot);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(invocation);

        CancellationTokenSource timeoutCts;
        if (timeout > TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan)
        {
            timeoutCts = new CancellationTokenSource(timeout, timeProvider);
        }
        else
        {
            timeoutCts = new CancellationTokenSource();
            if (timeout <= TimeSpan.Zero)
            {
                timeoutCts.Cancel();
            }
        }

        var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(callerCt, timeoutCts.Token);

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

        void DisposeCancellationSources()
        {
            lock (ctsLock)
            {
                if (!ctsDisposed)
                {
                    ctsDisposed = true;
                    linkedCts.Dispose();
                    timeoutCts.Dispose();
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
                        DisposeCancellationSources();

                        if (Interlocked.CompareExchange(ref callState, StateCompleted, StateRunning) != StateRunning)
                        {
                            OnAbandonedCallCompleted(slot);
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
                DisposeCancellationSources();
                if (isHalfOpenProbe)
                {
                    RevertHalfOpenProbe(slot);
                }
            }

            throw;
        }

        try
        {
            var result = await task.WaitAsync(timeout, timeProvider, callerCt).ConfigureAwait(false);
            if (isHalfOpenProbe)
            {
                OnHalfOpenProbeSucceeded(slot);
            }

            return result;
        }
        catch (TimeoutException)
        {
            CancelLinkedSafely();
            ObserveFaults(task);
            MarkAbandoned(slot, ref callState, isHalfOpenProbe);
            throw;
        }
        catch (OperationCanceledException) when (callerCt.IsCancellationRequested)
        {
            CancelLinkedSafely();
            ObserveFaults(task);
            if (isHalfOpenProbe)
            {
                RevertHalfOpenProbe(slot);
            }

            throw;
        }
        catch (OperationCanceledException)
        {
            CancelLinkedSafely();
            ObserveFaults(task);
            if (isHalfOpenProbe)
            {
                ReopenAfterProbeFailure(slot);
            }

            throw;
        }
        catch
        {
            if (isHalfOpenProbe)
            {
                ReopenAfterProbeFailure(slot);
            }

            throw;
        }
    }

    private void MarkAbandoned(PluginSlot slot, ref int callState, bool isHalfOpenProbe)
    {
        if (Interlocked.CompareExchange(ref callState, StateAbandoned, StateRunning) == StateRunning)
        {
            lock (slot.StateLock)
            {
                slot.ActiveAbandonedCount++;
                if (isHalfOpenProbe || slot.State == CircuitState.HalfOpen)
                {
                    slot.State = CircuitState.Open;
                    slot.OpenedTimestamp = _timeProvider.GetTimestamp();
                }
                else
                {
                    slot.AbandonedSinceReset++;
                    if (slot.AbandonedSinceReset >= _maxAbandonedCallsPerPlugin && slot.State == CircuitState.Closed)
                    {
                        slot.State = CircuitState.Open;
                        slot.OpenedTimestamp = _timeProvider.GetTimestamp();
                    }
                }
            }
        }
        else if (isHalfOpenProbe)
        {
            ReopenAfterProbeFailure(slot);
        }
    }

    private static void OnAbandonedCallCompleted(PluginSlot slot)
    {
        lock (slot.StateLock)
        {
            if (slot.ActiveAbandonedCount > 0)
            {
                slot.ActiveAbandonedCount--;
            }

            if (slot.State == CircuitState.Open && slot.ActiveAbandonedCount == 0)
            {
                slot.State = CircuitState.Closed;
                slot.AbandonedSinceReset = 0;
            }
        }
    }

    private static void OnHalfOpenProbeSucceeded(PluginSlot slot)
    {
        lock (slot.StateLock)
        {
            if (slot.State == CircuitState.HalfOpen)
            {
                slot.State = CircuitState.Closed;
                slot.AbandonedSinceReset = 0;
            }
        }
    }

    private void ReopenAfterProbeFailure(PluginSlot slot)
    {
        lock (slot.StateLock)
        {
            if (slot.State == CircuitState.HalfOpen)
            {
                slot.State = CircuitState.Open;
                slot.OpenedTimestamp = _timeProvider.GetTimestamp();
            }
        }
    }

    private static void RevertHalfOpenProbe(PluginSlot slot)
    {
        lock (slot.StateLock)
        {
            if (slot.State == CircuitState.HalfOpen)
            {
                slot.State = CircuitState.Open;
            }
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
