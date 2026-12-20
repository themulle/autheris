using System.Diagnostics.Metrics;
using Autheris.Domain.Diagnostics;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;

namespace Autheris.Application.Runtime.Budgets;

/// <summary>
/// Process-wide, lock-free budget tracking in-flight bytes across streaming and buffered query execution paths.
/// Exports an observable gauge and a rejection counter on <see cref="GatewayDiagnostics.Meter"/>.
/// Request paths that hold result values in memory charge them through an <see cref="InFlightByteReservation"/>
/// (<see cref="OpenReservation"/>); an exhausted budget fails the request with <see cref="SqlLimitKind.ResultBytes"/>.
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

        if (!TryAdd(bytes, countRejection: true))
        {
            lease = InFlightByteLease.Empty;
            return false;
        }

        lease = new InFlightByteLease(this, bytes);
        return true;
    }

    /// <summary>Opens a growing reservation for one request; dispose it when the request no longer holds the charged bytes.</summary>
    public InFlightByteReservation OpenReservation() => new(this);

    private bool TryAdd(long bytes, bool countRejection)
    {
        while (true)
        {
            var current = Volatile.Read(ref _currentBytes);
            if (bytes > _maxBytes - current)
            {
                if (countRejection)
                {
                    RejectionsCounter.Add(1);
                }

                return false;
            }

            if (Interlocked.CompareExchange(ref _currentBytes, current + bytes, current) == current)
            {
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

    /// <summary>
    /// The in-flight bytes of one request. <see cref="Charge"/> reserves from the budget in grants of at least
    /// <see cref="GrantBytes"/> (one atomic update per grant, not per value) and throws when the budget cannot cover the bytes;
    /// <see cref="ReleaseAll"/> returns them once the request has handed them off (for example after a flush), and disposal
    /// returns whatever is still held. One instance belongs to one request and is not thread-safe.
    /// </summary>
    public sealed class InFlightByteReservation : IDisposable
    {
        /// <summary>Minimum bytes reserved per grant.</summary>
        public const long GrantBytes = 256 * 1024;

        private const long ScalarEstimateBytes = 16;

        private readonly GlobalInFlightByteBudget _budget;
        private long _reserved;
        private long _used;

        internal InFlightByteReservation(GlobalInFlightByteBudget budget)
        {
            _budget = budget;
        }

        /// <summary>Bytes currently charged to this request.</summary>
        public long ChargedBytes => _used;

        /// <summary>Charges <paramref name="bytes"/> the request now holds; throws <see cref="SqlLimitExceededException"/> when the budget is exhausted.</summary>
        public void Charge(long bytes)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(bytes);
            var used = _used + bytes;
            if (used > _reserved)
            {
                var needed = used - _reserved;
                var grant = Math.Max(needed, GrantBytes);
                if (_budget.TryAdd(grant, countRejection: grant == needed))
                {
                    _reserved += grant;
                }
                else if (grant != needed && _budget.TryAdd(needed, countRejection: true))
                {
                    _reserved += needed;
                }
                else
                {
                    throw new SqlLimitExceededException(SqlLimitKind.ResultBytes, TargetSqlDialect.Ansi, used, _budget.MaxBytes);
                }
            }

            _used = used;
        }

        /// <summary>Charges one result value: two bytes per char of text, the length of binary values, a fixed estimate otherwise.</summary>
        public void ChargeValue(object? value)
        {
            switch (value)
            {
                case null or DBNull:
                    return;
                case string s:
                    Charge(s.Length * 2L);
                    return;
                case byte[] b:
                    Charge(b.Length);
                    return;
                default:
                    Charge(ScalarEstimateBytes);
                    return;
            }
        }

        /// <summary>Returns every reserved byte to the budget; later charges reserve again.</summary>
        public void ReleaseAll()
        {
            if (_reserved > 0)
            {
                _budget.Release(_reserved);
            }

            _reserved = 0;
            _used = 0;
        }

        public void Dispose() => ReleaseAll();
    }
}
