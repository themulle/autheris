namespace Autheris.Api.Middleware;

using System;
using System.IO;
using System.IO.Pipelines;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http.Features;

/// <summary>
/// Wraps <see cref="IHttpResponseBodyFeature"/> for required-audit routes so both <see cref="Stream"/> and
/// <see cref="Writer"/> write into <see cref="BoundedResponseBufferStream"/> and <see cref="StartAsync"/> is
/// deferred until the required audit write succeeds (unless the buffer falls back to pass-through).
/// </summary>
internal sealed class BufferedAuditResponseBodyFeature : IHttpResponseBodyFeature, IDisposable
{
    private readonly IHttpResponseBodyFeature _inner;
    private readonly BoundedResponseBufferStream _buffer;
    private PipeWriter? _writer;

    public BufferedAuditResponseBodyFeature(IHttpResponseBodyFeature inner, BoundedResponseBufferStream buffer)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _buffer = buffer ?? throw new ArgumentNullException(nameof(buffer));
    }

    public Stream Stream => _buffer;

    public PipeWriter Writer => _writer ??= PipeWriter.Create(_buffer, new StreamPipeWriterOptions(leaveOpen: true));

    public void DisableBuffering()
    {
        _buffer.SwitchToPassThrough("DisableBuffering");
        _inner.DisableBuffering();
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (!_buffer.IsPassThrough && _buffer.ShouldStartPassThroughForResponse())
        {
            await _buffer.SwitchToPassThroughAsync("StreamingContentType", cancellationToken).ConfigureAwait(false);
        }

        if (_buffer.IsPassThrough)
        {
            await _inner.StartAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task CompleteAsync()
    {
        await FlushWriterAsync(CancellationToken.None).ConfigureAwait(false);
        if (_buffer.IsPassThrough)
        {
            await _inner.CompleteAsync().ConfigureAwait(false);
        }
    }

    public async Task SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken = default)
    {
        await FlushWriterAsync(cancellationToken).ConfigureAwait(false);
        await _buffer.SwitchToPassThroughAsync("SendFile", cancellationToken).ConfigureAwait(false);
        await _inner.SendFileAsync(path, offset, count, cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask FlushWriterAsync(CancellationToken cancellationToken)
    {
        if (_writer is not null)
        {
            await _writer.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        _writer?.Complete();
    }
}
