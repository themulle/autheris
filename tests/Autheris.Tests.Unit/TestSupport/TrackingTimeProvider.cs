namespace Autheris.Tests.Unit.TestSupport;

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Time.Testing;

/// <summary>A <see cref="FakeTimeProvider"/> that counts the timers not yet disposed (a pending <c>Task.Delay</c>, <c>PeriodicTimer</c>, timeout CTS or <c>WaitAsync</c> each holds one).</summary>
public sealed class TrackingTimeProvider : FakeTimeProvider
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<TrackedTimer, TimeSpan> _timers = new();
    private int _pending;

    public TrackingTimeProvider()
    {
    }

    public TrackingTimeProvider(DateTimeOffset start)
        : base(start)
    {
    }

    public int PendingTimers => Volatile.Read(ref _pending);

    /// <summary>True while a timer that was created with this due time is not yet disposed, so advancing the clock by it completes that wait.</summary>
    public bool IsWaitingFor(TimeSpan dueTime) => _timers.Values.Contains(dueTime);

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Interlocked.Increment(ref _pending);
        var timer = new TrackedTimer(base.CreateTimer(callback, state, dueTime, period), this);
        _timers[timer] = dueTime;
        return timer;
    }

    private sealed class TrackedTimer(ITimer inner, TrackingTimeProvider owner) : ITimer
    {
        private int _disposed;

        public bool Change(TimeSpan dueTime, TimeSpan period) => inner.Change(dueTime, period);

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                owner._timers.TryRemove(this, out _);
                Interlocked.Decrement(ref owner._pending);
            }

            inner.Dispose();
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
