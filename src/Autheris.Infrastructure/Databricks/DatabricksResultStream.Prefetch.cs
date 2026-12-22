namespace Autheris.Infrastructure.Databricks;

using System.Threading.Channels;

/// <summary>
/// Chunk downloads ahead of the reader (#2024). One background pump walks the chunk links in strict index order: it waits for a free
/// slot, requests the link only then (so a link is fresh when its download starts), validates and refreshes it exactly like the
/// one-at-a-time path, and starts the download into pooled memory. The reader takes the finished chunks in the same order. A slot is
/// held from the link request until the reader has finished the chunk, so at most <c>prefetch + 1</c> chunk bodies exist at once.
/// Process-wide budget is only ever tried, never waited for: a download that cannot reserve it is given up and the chunk is streamed
/// directly when the reader reaches it, and the pump then waits for the reader to catch up before it goes ahead again.
/// </summary>
internal sealed partial class DatabricksResultStream
{
    private Task? _pump;
    private CancellationTokenSource? _stop;
    private SemaphoreSlim? _permits;
    private Channel<ChunkSlot>? _slots;
    private ChunkSlot? _current;
    private ChunkSlot? _waiting;
    private Exception? _failure;
    private Task? _cancelTask;
    private readonly object _cancelGate = new();
    private volatile bool _degraded;
    private bool _disposed;

    private sealed record ChunkSlot(DatabricksExternalLink Link, Task<DatabricksChunkBuffer?> Download);

    /// <summary>A step deadline that is re-armed on progress, so only a stalled step times out, never a slow but moving one.</summary>
    private sealed class IdleDeadline : IDisposable
    {
        private readonly CancellationTokenSource _deadline;
        private readonly CancellationTokenSource _linked;
        private readonly TimeSpan _timeout;

        public IdleDeadline(TimeSpan timeout, TimeProvider time, CancellationToken stop)
        {
            _timeout = timeout;
            _deadline = new CancellationTokenSource(timeout, time);
            _linked = CancellationTokenSource.CreateLinkedTokenSource(stop, _deadline.Token);
        }

        public CancellationToken Token => _linked.Token;

        public bool TimedOut => _deadline.IsCancellationRequested;

        public void Touch() => _deadline.CancelAfter(_timeout);

        public void Dispose()
        {
            _linked.Dispose();
            _deadline.Dispose();
        }
    }

    private Exception? Failure => Volatile.Read(ref _failure);

    private void EnsurePumpStarted()
    {
        if (_pump is not null)
        {
            return;
        }

        _stop = new CancellationTokenSource();
        _permits = new SemaphoreSlim(_prefetch + 1, _prefetch + 1);
        _slots = Channel.CreateUnbounded<ChunkSlot>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        var stop = _stop.Token;
        // Runs inline until its first real await (the link request); it never blocks the caller.
        _pump = PumpAsync(stop);
    }

    private async Task<bool> OpenNextPrefetchedAsync(CancellationTokenSource readDeadline, CancellationToken ct)
    {
        // The link request and the download have their own stall deadlines and report every failure through the slot. A whole chunk that
        // arrives slowly but steadily must not run into the deadline of a single read, so that one is paused while waiting for them.
        readDeadline.CancelAfter(System.Threading.Timeout.InfiniteTimeSpan);
        EnsurePumpStarted();
        if (!await _slots!.Reader.WaitToReadAsync(ct).ConfigureAwait(false) || !_slots.Reader.TryRead(out var slot))
        {
            return Failure is { } failed ? throw failed : false;
        }

        _waiting = slot;
        var buffer = await slot.Download.WaitAsync(ct).ConfigureAwait(false);
        _waiting = null;
        _current = slot;
        readDeadline.CancelAfter(_readTimeout);
        if (buffer is not null)
        {
            _body = buffer;
        }
        else
        {
            // No process-wide budget for this chunk: stream it directly, one chunk at a time.
            var link = await RefreshIfExpiredAsync(slot.Link, ct).ConfigureAwait(false);
            _body = await _fetcher.OpenAsync(link, _allowedHosts, _bytes, ct).ConfigureAwait(false);
        }

        _reader = new Apache.Arrow.Ipc.ArrowStreamReader(_body, leaveOpen: true);
        return true;
    }

    private void ReleasePrefetchSlot()
    {
        if (_current is not null)
        {
            _current = null;
            _permits?.Release();
        }
    }

    private async Task PumpAsync(CancellationToken stop)
    {
        var expected = 0;
        long rows = 0;
        int? next = null;
        try
        {
            while (true)
            {
                await AcquireSlotAsync(stop).ConfigureAwait(false);
                var link = await PrepareLinkAsync(expected, rows, next, stop).ConfigureAwait(false);
                if (link is null)
                {
                    _permits!.Release();
                    break;
                }

                expected++;
                rows += link.RowCount;
                next = _pending.Count == 0 ? link.NextChunkIndex : null;
                _slots!.Writer.TryWrite(new ChunkSlot(link, DownloadAsync(link, stop)));
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!stop.IsCancellationRequested)
            {
                RecordFailure(ex);
            }
        }
        finally
        {
            _slots!.Writer.TryComplete();
        }
    }

    /// <summary>The validated, fresh link of the next chunk, or null at the end of the result.</summary>
    private async Task<DatabricksExternalLink?> PrepareLinkAsync(int expected, long rows, int? next, CancellationToken stop)
    {
        using var idle = new IdleDeadline(_readTimeout, _time, stop);
        try
        {
            if (_pending.Count == 0)
            {
                if (next is not { } index)
                {
                    return null;
                }

                foreach (var fetched in await _fetchChunk(index, idle.Token).ConfigureAwait(false))
                {
                    _pending.Enqueue(fetched);
                }

                if (_pending.Count == 0)
                {
                    throw Protocol("A result chunk has no external link.");
                }
            }

            var link = _pending.Dequeue();
            ValidateLink(link, expected, rows);
            return await RefreshIfExpiredAsync(link, idle.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !stop.IsCancellationRequested)
        {
            throw ToFailure(ex);
        }
    }

    private async Task AcquireSlotAsync(CancellationToken stop)
    {
        if (_degraded)
        {
            // The last download ahead found no process-wide budget: wait until the reader has taken everything, then try again.
            for (var i = 0; i <= _prefetch; i++)
            {
                await _permits!.WaitAsync(stop).ConfigureAwait(false);
            }

            _degraded = false;
            _permits!.Release(_prefetch);
            return;
        }

        await _permits!.WaitAsync(stop).ConfigureAwait(false);
    }

    /// <summary>
    /// Downloads one chunk into pooled memory. Returns null when the process-wide budget cannot hold it (nothing stays reserved).
    /// Only a stalled download times out: the deadline is re-armed whenever bytes arrive and never depends on the reader.
    /// </summary>
    private async Task<DatabricksChunkBuffer?> DownloadAsync(DatabricksExternalLink link, CancellationToken stop)
    {
        DatabricksChunkBuffer? buffer = null;
        IdleDeadline? idle = null;
        long received = 0;
        try
        {
            idle = new IdleDeadline(_readTimeout, _time, stop);
            using var body = await _fetcher.OpenAsync(link, _allowedHosts, _bytes, idle.Token).ConfigureAwait(false);
            buffer = new DatabricksChunkBuffer(_inFlight);
            while (true)
            {
                if (!buffer.TryAddSegment(out var segment))
                {
                    buffer.Dispose();
                    buffer = null;
                    // The chunk is transferred again when the reader reaches it; its bytes count once against the result limit.
                    _bytes.Refund(received);
                    _degraded = true;
                    return null;
                }

                var filled = 0;
                while (filled < segment.Length)
                {
                    var read = await body.ReadAsync(segment[filled..], idle.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    filled += read;
                    received += read;
                    idle.Touch();
                }

                if (filled < segment.Length)
                {
                    buffer.Seal(filled);
                    break;
                }
            }

            var done = buffer;
            buffer = null;
            return done;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            buffer?.Dispose();
            if (stop.IsCancellationRequested)
            {
                throw;
            }

            throw RecordFailure(ex);
        }
        finally
        {
            idle?.Dispose();
        }
    }

    private static Exception ToFailure(Exception ex) => ex switch
    {
        DatabricksProviderException => ex,
        OperationCanceledException => Timeout(),
        _ => new DatabricksProviderException(DatabricksErrorCodes.Http, "The external result chunk could not be downloaded.")
    };

    private static DatabricksProviderException Timeout() =>
        new(DatabricksErrorCodes.Timeout, "The Databricks result exceeded the command timeout and was cancelled.");

    /// <summary>Records the first failure, stops every other download and cancels the statement once; returns the recorded failure.</summary>
    private Exception RecordFailure(Exception ex)
    {
        var failure = ToFailure(ex);
        if (Interlocked.CompareExchange(ref _failure, failure, null) is null)
        {
            _stop!.Cancel();
            _ = CancelStatementOnce();
        }

        return Failure!;
    }

    /// <summary>Cancels the statement on Databricks at most once, however many failures or callers there are.</summary>
    private Task CancelStatementOnce()
    {
        lock (_cancelGate)
        {
            return _cancelTask ??= _cancelStatement();
        }
    }

    private static async ValueTask DrainAsync(ChunkSlot slot)
    {
        try
        {
            (await slot.Download.ConfigureAwait(false))?.Dispose();
        }
        catch (Exception)
        {
            // The download failed or was cancelled; it returned its own buffer.
        }
    }

    private async ValueTask DisposePrefetchAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _completed = true;
        _stop!.Cancel();
        CloseChunk();
        await _pump!.ConfigureAwait(false);
        if (_waiting is { } waiting)
        {
            await DrainAsync(waiting).ConfigureAwait(false);
        }

        while (_slots!.Reader.TryRead(out var slot))
        {
            await DrainAsync(slot).ConfigureAwait(false);
        }

        if (_cancelTask is { } cancel)
        {
            await cancel.ConfigureAwait(false);
        }

        _stop.Dispose();
        _permits!.Dispose();
    }
}
