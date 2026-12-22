namespace Autheris.Infrastructure.Databricks;

using System.Buffers;
using Autheris.Application.Runtime.Budgets;

/// <summary>
/// One downloaded result chunk held in pooled memory (#2024): fixed-size segments rented from <see cref="ArrayPool{T}"/>, each
/// reserved in the process-wide in-flight byte budget before it is rented. After <see cref="Seal"/> it is a forward-only read stream
/// over the segments. Disposing returns every segment and every reservation exactly once; it is safe to dispose more than once.
/// </summary>
internal sealed class DatabricksChunkBuffer : Stream
{
    /// <summary>Size of one segment; equals the grant size of the in-flight byte budget.</summary>
    internal const int SegmentBytes = 256 * 1024;

    private readonly GlobalInFlightByteBudget? _budget;
    private readonly List<byte[]> _segments = [];
    private readonly List<GlobalInFlightByteBudget.InFlightByteLease> _leases = [];
    private int _tailLength;
    private int _segment;
    private int _offset;
    private bool _disposed;

    internal DatabricksChunkBuffer(GlobalInFlightByteBudget? budget)
    {
        _budget = budget;
    }

    /// <summary>Segments currently rented (test and diagnostics hook).</summary>
    internal int SegmentCount => _segments.Count;

    public override bool CanRead => !_disposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <summary>
    /// Reserves and rents one more segment; false when the process-wide budget cannot cover it (nothing is rented then and the caller
    /// must give the chunk up instead of waiting for budget). Downloading ahead is optional work: it stops at half of the budget, so it
    /// never makes the gateway refuse another request.
    /// </summary>
    internal bool TryAddSegment(out Memory<byte> segment)
    {
        var lease = GlobalInFlightByteBudget.InFlightByteLease.Empty;
        if (_budget is not null && (_budget.CurrentBytes + SegmentBytes > _budget.MaxBytes / 2 || !_budget.TryReserve(SegmentBytes, out lease)))
        {
            segment = default;
            return false;
        }

        var array = ArrayPool<byte>.Shared.Rent(SegmentBytes);
        _segments.Add(array);
        _leases.Add(lease);
        segment = array.AsMemory(0, SegmentBytes);
        return true;
    }

    /// <summary>Records how many bytes of the last segment were filled; an empty last segment is returned right away.</summary>
    internal void Seal(int tailLength)
    {
        if (tailLength == 0 && _segments.Count > 0)
        {
            var last = _segments.Count - 1;
            ArrayPool<byte>.Shared.Return(_segments[last], clearArray: true);
            _leases[last].Dispose();
            _segments.RemoveAt(last);
            _leases.RemoveAt(last);
            _tailLength = SegmentBytes;
        }
        else
        {
            _tailLength = tailLength;
        }
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var total = 0;
        while (!buffer.IsEmpty && _segment < _segments.Count)
        {
            var limit = _segment == _segments.Count - 1 ? _tailLength : SegmentBytes;
            var available = limit - _offset;
            if (available <= 0)
            {
                _segment++;
                _offset = 0;
                continue;
            }

            var n = Math.Min(available, buffer.Length);
            _segments[_segment].AsSpan(_offset, n).CopyTo(buffer);
            _offset += n;
            buffer = buffer[n..];
            total += n;
        }

        return total;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        cancellationToken.IsCancellationRequested ? ValueTask.FromCanceled<int>(cancellationToken) : ValueTask.FromResult(Read(buffer.Span));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true;
            foreach (var segment in _segments)
            {
                ArrayPool<byte>.Shared.Return(segment, clearArray: true);
            }

            foreach (var lease in _leases)
            {
                lease.Dispose();
            }

            _segments.Clear();
            _leases.Clear();
        }

        base.Dispose(disposing);
    }
}
