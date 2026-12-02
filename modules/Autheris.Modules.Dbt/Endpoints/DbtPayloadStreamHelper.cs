namespace Autheris.Modules.Dbt;

using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

internal static class DbtPayloadStreamHelper
{
    internal static long ResolveMaxManifestBytes(HttpContext context, long fallbackMaxManifestBytes = DbtModuleOptions.DefaultMaxManifestBytes)
    {
        var configured = context.RequestServices?.GetService<IOptions<DbtModuleOptions>>()?.Value;
        if (configured is not null)
        {
            return DbtModuleOptions.ValidateLimit(configured.MaxManifestBytes);
        }

        var endpointLimit = context.GetEndpoint()?
            .Metadata
            .GetOrderedMetadata<IRequestSizeLimitMetadata>()
            .LastOrDefault()?
            .MaxRequestBodySize;
        if (endpointLimit is { } metadataLimit)
        {
            return DbtModuleOptions.ValidateLimit(metadataLimit);
        }

        return DbtModuleOptions.ValidateLimit(fallbackMaxManifestBytes);
    }

    internal static string FormatTooLargeMessage(string subject, long maxBytes) =>
        maxBytes == DbtModuleOptions.DefaultMaxManifestBytes
            ? $"{subject} exceeds maximum allowed size (100 MB)."
            : $"{subject} exceeds maximum allowed size ({maxBytes} bytes).";

    internal static bool TryOpenPayloadStream(
        HttpContext context,
        IModuleRequestContext requestContext,
        long maxBytes,
        string tooLargeMessage,
        out PreparedPayloadStream? prepared,
        out IResult? errorResult)
    {
        if (!TryParseContentEncoding(context.Request.Headers, out var isGzip))
        {
            prepared = null;
            errorResult = requestContext.Problem(
                StatusCodes.Status415UnsupportedMediaType,
                "UNSUPPORTED_MEDIA_TYPE",
                "Unsupported Content-Encoding. Supported values are 'gzip' and 'identity'.",
                context);
            return false;
        }

        var limitError = requestContext.TryApplyBodyLimit(context.Request, maxBytes, tooLargeMessage);
        if (limitError is not null)
        {
            prepared = null;
            errorResult = limitError;
            return false;
        }

        var rawStream = new BoundedReadStream(context.Request.Body, maxBytes, leaveOpen: true);
        if (isGzip)
        {
            var gzipStream = new GZipStream(rawStream, CompressionMode.Decompress, leaveOpen: true);
            var decodedStream = new BoundedReadStream(gzipStream, maxBytes, leaveOpen: true);
            prepared = new PreparedPayloadStream(rawStream, decodedStream, gzipStream);
        }
        else
        {
            prepared = new PreparedPayloadStream(rawStream, rawStream, gzipStream: null);
        }

        errorResult = null;
        return true;
    }

    private static bool TryParseContentEncoding(IHeaderDictionary headers, out bool isGzip)
    {
        isGzip = false;
        if (!headers.TryGetValue("Content-Encoding", out var values) || values.Count == 0)
        {
            return true;
        }

        var gzipCount = 0;
        foreach (var headerValue in values)
        {
            if (string.IsNullOrWhiteSpace(headerValue))
            {
                continue;
            }

            foreach (var rawToken in headerValue.Split(','))
            {
                var token = rawToken.Trim();
                if (token.Length == 0)
                {
                    return false;
                }

                if (string.Equals(token, "gzip", StringComparison.OrdinalIgnoreCase))
                {
                    gzipCount++;
                    if (gzipCount > 1)
                    {
                        return false;
                    }
                }
                else if (!string.Equals(token, "identity", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }

        isGzip = gzipCount == 1;
        return true;
    }
}

internal sealed class PreparedPayloadStream(
    BoundedReadStream rawStream,
    BoundedReadStream payloadStream,
    GZipStream? gzipStream) : IAsyncDisposable
{
    public BoundedReadStream RawStream { get; } = rawStream;
    public BoundedReadStream PayloadStream { get; } = payloadStream;
    public Stream Stream => PayloadStream;

    public async ValueTask DisposeAsync()
    {
        if (gzipStream is not null)
        {
            await PayloadStream.DisposeAsync().ConfigureAwait(false);
            await gzipStream.DisposeAsync().ConfigureAwait(false);
        }

        await RawStream.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// Streaming read wrapper that enforces a hard byte cap without buffering the payload,
/// protecting against oversized chunked requests and gzip decompression bombs.
/// </summary>
internal sealed class BoundedReadStream(Stream inner, long maxBytes, bool leaveOpen = false) : Stream
{
    private readonly Stream _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    private readonly long _maxBytes = maxBytes > 0 ? maxBytes : throw new ArgumentOutOfRangeException(nameof(maxBytes));
    private readonly bool _leaveOpen = leaveOpen;
    private long _bytesRead;

    public long BytesRead => _bytesRead;

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => _bytesRead; set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        var readLimit = ComputeReadSliceLength(buffer.Length);
        var read = _inner.Read(buffer[..readLimit]);
        return AccountBytes(read);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        var readLimit = ComputeReadSliceLength(buffer.Length);
        var read = await _inner.ReadAsync(buffer[..readLimit], cancellationToken).ConfigureAwait(false);
        return AccountBytes(read);
    }

    public override int ReadByte()
    {
        Span<byte> single = stackalloc byte[1];
        return Read(single) == 0 ? -1 : single[0];
    }

    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_leaveOpen)
        {
            _inner.Dispose();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (!_leaveOpen)
        {
            await _inner.DisposeAsync().ConfigureAwait(false);
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    private int ComputeReadSliceLength(int bufferLength)
    {
        var remaining = _maxBytes - _bytesRead;
        var maxToRead = remaining >= int.MaxValue ? int.MaxValue : (int)remaining + 1;
        return Math.Min(bufferLength, maxToRead);
    }

    private int AccountBytes(int read)
    {
        if (read <= 0)
        {
            return 0;
        }

        _bytesRead += read;
        if (_bytesRead > _maxBytes)
        {
            throw new BadHttpRequestException(
                $"Request payload exceeds the maximum allowed size of {_maxBytes} bytes.",
                StatusCodes.Status413PayloadTooLarge);
        }

        return read;
    }
}
