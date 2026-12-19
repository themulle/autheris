using System.Diagnostics.Metrics;
using Autheris.Domain.Diagnostics;

namespace Autheris.Application.Runtime.Budgets;

/// <summary>
/// Process-wide, lock-free budget tracking in-flight bytes across streaming and buffered query execution paths.
/// Exports an observable gauge and a rejection counter on <see cref="GatewayDiagnostics.Meter"/>.
/// </summary>
public sealed class GlobalInFlightByteBudget
{
    public const long DefaultMaxBytes = 512L * 1024 * 1024;
    public const string InFlightBytesMetricName = "autheris_runtime_inflight_bytes";
    public const string RejectionsMetricName = "autheris_runtime_inflight_budget_rejections_total";

    private static readonly Counter<long> RejectionsCounter =
        GatewayDiagnostics.Meter.CreateCounter<long>(
            RejectionsMetricName,
            description: "Number of in-flight byte budget reservations rejected because the configured cap would be exceeded");

    private readonly long _maxBytes;
    private readonly ObservableGauge<long> _inFlightGauge;
    private long _currentBytes;

    public GlobalInFlightByteBudget(long maxBytes = DefaultMaxBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        _maxBytes = maxBytes;
        _inFlightGauge = GatewayDiagnostics.Meter.CreateObservableGauge(
            InFlightBytesMetricName,
            () => Volatile.Read(ref _currentBytes),
            unit: "bytes",
            description: "Current number of bytes reserved in the runtime in-flight byte budget");
    }

    public long MaxBytes => _maxBytes;

    public long CurrentBytes => Volatile.Read(ref _currentBytes);

    /// <summary>
    /// Attempts to reserve <paramref name="bytes"/> from the budget without blocking.
    /// On success, returns <see langword="true"/> and a lease that releases the reservation exactly once on disposal.
    /// </summary>
    public bool TryReserve(long bytes, out InFlightByteLease lease)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);

        if (bytes == 0)
        {
            lease = InFlightByteLease.Empty;
            return true;
        }

        while (true)
        {
            var current = Volatile.Read(ref _currentBytes);
            if (bytes > _maxBytes - current)
            {
                RejectionsCounter.Add(1);
                lease = InFlightByteLease.Empty;
                return false;
            }

            if (Interlocked.CompareExchange(ref _currentBytes, current + bytes, current) == current)
            {
                lease = new InFlightByteLease(this, bytes);
                return true;
            }
        }
    }

    private void Release(long bytes)
    {
        if (bytes <= 0)
        {
            return;
        }

        Interlocked.Add(ref _currentBytes, -bytes);
    }

    /// <summary>
    /// Disposable reservation lease returned by <see cref="TryReserve"/>. Double-disposal is a safe no-op.
    /// </summary>
    public sealed class InFlightByteLease : IDisposable
    {
        public static readonly InFlightByteLease Empty = new();

        private readonly GlobalInFlightByteBudget? _budget;
        private readonly long _bytes;
        private int _released;

        private InFlightByteLease()
        {
            _released = 1;
        }

        internal InFlightByteLease(GlobalInFlightByteBudget budget, long bytes)
        {
            _budget = budget;
            _bytes = bytes;
        }

        public long ReservedBytes => _bytes;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                _budget!.Release(_bytes);
            }
        }
    }
}
