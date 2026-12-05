namespace Autheris.Api.Middleware;

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Tracks an atomic process-wide byte budget for buffered required-audit responses so concurrent
/// large responses switch to pass-through before exhausting memory.
/// </summary>
internal sealed class AuditBufferBudget
{
    public const long DefaultGlobalMaxBytes = 128L * 1024 * 1024;
    public static AuditBufferBudget Default { get; } = new(DefaultGlobalMaxBytes);

    private readonly long _maxBytes;
    private long _usedBytes;

    public AuditBufferBudget(long maxBytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        _maxBytes = maxBytes;
    }

    public long MaxBytes => _maxBytes;
    public long UsedBytes => Volatile.Read(ref _usedBytes);

    public bool TryReserve(long bytes)
    {
        if (bytes <= 0)
        {
            return true;
        }

        while (true)
        {
            var current = Volatile.Read(ref _usedBytes);
            if (bytes > _maxBytes - current)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _usedBytes, current + bytes, current) == current)
            {
                return true;
            }
        }
    }

    public void Release(long bytes)
    {
        if (bytes <= 0)
        {
            return;
        }

        var remaining = Interlocked.Add(ref _usedBytes, -bytes);
        if (remaining < 0)
        {
            Interlocked.CompareExchange(ref _usedBytes, 0, remaining);
        }
    }
}

/// <summary>
/// Response body stream used by <see cref="AccessAuditMiddleware"/> and <see cref="GatewayExtensibilityMiddleware"/>.
/// Buffers at most <c>maxBufferBytes</c> (and within any configured global budget). When the limit would be exceeded
/// or the response turns out to be streaming (text/event-stream, multipart/*, ndjson), any registered pre-pass-through
/// intent audit callback runs BEFORE switching to pass-through or writing any bytes to the inner stream.
/// </summary>
internal sealed class BoundedResponseBufferStream : Stream
{
    private readonly Stream _inner;
    private readonly HttpResponse? _response;
    private readonly long _maxBufferBytes;
    private readonly Func<string, CancellationToken, ValueTask>? _onBeforePassThroughAsync;
    private readonly AuditBufferBudget? _globalBudget;
    private readonly MemoryStream _buffer = new();
    private long _reservedGlobalBytes;
    private bool _intentAudited;
    private bool _discarded;

    public BoundedResponseBufferStream(
        Stream inner,
        long maxBufferBytes,
        HttpResponse? response = null,
        Func<string, CancellationToken, ValueTask>? onBeforePassThroughAsync = null,
        AuditBufferBudget? globalBudget = null)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBufferBytes);
        _inner = inner;
        _maxBufferBytes = maxBufferBytes;
        _response = response;
        _onBeforePassThroughAsync = onBeforePassThroughAsync;
        _globalBudget = globalBudget;
    }

    /// <summary>True when buffering was abandoned and the response is streamed directly to the client.</summary>
    public bool IsPassThrough { get; private set; }

    /// <summary>True when the pre-pass-through audit callback failed; no bytes were written to the inner stream.</summary>
    public bool IntentAuditFailed { get; private set; }

    /// <summary>Reason why pass-through mode was entered (for logging).</summary>
    public string? PassThroughReason { get; private set; }

    public long BufferedLength => _buffer.Length;

    /// <summary>
    /// Zero-copy view over the underlying buffer via <see cref="MemoryStream.TryGetBuffer"/>.
    /// Avoids allocating a second <c>byte[]</c> when no egress interceptor mutates the response body.
    /// </summary>
    public ReadOnlyMemory<byte> WrittenMemory =>
        _buffer.TryGetBuffer(out var segment)
            ? segment.AsMemory(0, (int)_buffer.Length)
            : _buffer.ToArray();

    public byte[] GetBufferedBytes() => _buffer.ToArray();

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (_discarded)
        {
            return;
        }

        if (IntentAuditFailed)
        {
            throw new AuditUnavailableException("Required pre-pass-through audit failed (fail-closed).");
        }

        if (!IsPassThrough && ShouldSwitchToPassThrough(buffer.Length, out var reason))
        {
            InvokeBeforePassThroughSync(reason);
            EnterPassThrough(reason);
            if (_buffer.Length > 0)
            {
                _buffer.Position = 0;
                _buffer.CopyTo(_inner);
            }
            ClearAndReleaseBuffer();
        }

        if (IsPassThrough)
        {
            _inner.Write(buffer);
        }
        else
        {
            _buffer.Write(buffer);
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_discarded)
        {
            return;
        }

        if (IntentAuditFailed)
        {
            throw new AuditUnavailableException("Required pre-pass-through audit failed (fail-closed).");
        }

        if (!IsPassThrough && ShouldSwitchToPassThrough(buffer.Length, out var reason))
        {
            await InvokeBeforePassThroughAsync(reason, cancellationToken).ConfigureAwait(false);
            EnterPassThrough(reason);
            if (_buffer.Length > 0)
            {
                await _inner.WriteAsync(WrittenMemory, cancellationToken).ConfigureAwait(false);
            }
            ClearAndReleaseBuffer();
        }

        if (IsPassThrough)
        {
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            _buffer.Write(buffer.Span);
        }
    }

    public override void Flush()
    {
        if (_discarded || IntentAuditFailed)
        {
            return;
        }

        if (IsPassThrough)
        {
            _inner.Flush();
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        if (_discarded || IntentAuditFailed)
        {
            return Task.CompletedTask;
        }

        // While buffering, flushes are deferred until the egress phase writes the final body.
        return IsPassThrough ? _inner.FlushAsync(cancellationToken) : Task.CompletedTask;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ReleaseGlobalBudget();
            _buffer.Dispose();
        }
        base.Dispose(disposing);
    }

    internal bool ShouldStartPassThroughForResponse() =>
        _response != null && IsStreamingContentType(_response.ContentType);

    private bool ShouldSwitchToPassThrough(int incomingBytes, out string reason)
    {
        if (_buffer.Length + incomingBytes > _maxBufferBytes)
        {
            reason = "BufferLimitExceeded";
            return true;
        }

        if (_response != null && IsStreamingContentType(_response.ContentType))
        {
            reason = "StreamingContentType";
            return true;
        }

        if (_globalBudget != null)
        {
            if (!_globalBudget.TryReserve(incomingBytes))
            {
                reason = "GlobalBufferBudgetExceeded";
                return true;
            }

            _reservedGlobalBytes += incomingBytes;
        }

        reason = string.Empty;
        return false;
    }

    private void EnterPassThrough(string reason)
    {
        PassThroughReason = reason;
        IsPassThrough = true;
    }

    public void DiscardBufferedBytes()
    {
        _discarded = true;
        if (!IsPassThrough)
        {
            ClearAndReleaseBuffer();
        }
    }

    public void SwitchToPassThrough(string reason)
    {
        if (_discarded)
        {
            return;
        }

        if (IntentAuditFailed)
        {
            throw new AuditUnavailableException("Required pre-pass-through audit failed (fail-closed).");
        }

        if (IsPassThrough)
        {
            return;
        }

        InvokeBeforePassThroughSync(reason);
        EnterPassThrough(reason);
        if (_buffer.Length > 0)
        {
            _buffer.Position = 0;
            _buffer.CopyTo(_inner);
        }
        ClearAndReleaseBuffer();
    }

    public async ValueTask SwitchToPassThroughAsync(string reason, CancellationToken cancellationToken = default)
    {
        if (_discarded)
        {
            return;
        }

        if (IntentAuditFailed)
        {
            throw new AuditUnavailableException("Required pre-pass-through audit failed (fail-closed).");
        }

        if (IsPassThrough)
        {
            return;
        }

        await InvokeBeforePassThroughAsync(reason, cancellationToken).ConfigureAwait(false);
        EnterPassThrough(reason);
        if (_buffer.Length > 0)
        {
            await _inner.WriteAsync(WrittenMemory, cancellationToken).ConfigureAwait(false);
        }
        ClearAndReleaseBuffer();
    }

    private async ValueTask InvokeBeforePassThroughAsync(string reason, CancellationToken cancellationToken)
    {
        if (_onBeforePassThroughAsync is null || _intentAudited)
        {
            return;
        }

        PassThroughReason = reason;
        try
        {
            await _onBeforePassThroughAsync(reason, cancellationToken).ConfigureAwait(false);
            _intentAudited = true;
        }
        catch
        {
            IntentAuditFailed = true;
            ClearAndReleaseBuffer();
            throw;
        }
    }

    private void InvokeBeforePassThroughSync(string reason)
    {
        if (_onBeforePassThroughAsync is null || _intentAudited)
        {
            return;
        }

        PassThroughReason = reason;
        try
        {
            var previousContext = SynchronizationContext.Current;
            if (previousContext is not null)
            {
                SynchronizationContext.SetSynchronizationContext(null);
            }

            try
            {
                _onBeforePassThroughAsync(reason, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            }
            finally
            {
                if (previousContext is not null)
                {
                    SynchronizationContext.SetSynchronizationContext(previousContext);
                }
            }

            _intentAudited = true;
        }
        catch
        {
            IntentAuditFailed = true;
            ClearAndReleaseBuffer();
            throw;
        }
    }

    private void ClearAndReleaseBuffer()
    {
        _buffer.SetLength(0);
        _buffer.Position = 0;
        _buffer.Capacity = 0;
        ReleaseGlobalBudget();
    }

    private void ReleaseGlobalBudget()
    {
        if (_globalBudget != null && _reservedGlobalBytes > 0)
        {
            var toRelease = _reservedGlobalBytes;
            _reservedGlobalBytes = 0;
            _globalBudget.Release(toRelease);
        }
    }

    internal static bool IsStreamingContentType(string? contentType)
    {
        if (string.IsNullOrEmpty(contentType))
        {
            return false;
        }

        return contentType.StartsWith("text/event-stream", StringComparison.OrdinalIgnoreCase) ||
               contentType.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) ||
               contentType.StartsWith("application/x-ndjson", StringComparison.OrdinalIgnoreCase) ||
               contentType.StartsWith("application/graphql-response+jsonl", StringComparison.OrdinalIgnoreCase) ||
               contentType.StartsWith("application/jsonl", StringComparison.OrdinalIgnoreCase);
    }
}
