using System.Security.Cryptography;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Middleware;

/// <summary>
/// Binds the step-up approval scope of every HTTP request to the complete request (method, path, query and body digest) before the first
/// read runs, so each entry point (REST data, OData, streams, change feed, exports, OLAP, procedures, metrics, products) is one operation:
/// the layers it runs through share one approval, and a different request needs its own. An entry point that knows its operation better
/// (GraphQL, WebSQL, Trino) replaces the binding. A request whose body is too large to digest stays unbound: then every read carries its
/// own payload and its own approval.
/// </summary>
public static class HttpStepUpOperationBindingMiddleware
{
    /// <summary>The largest body that is digested.</summary>
    internal const int MaxBodyBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Bodies up to this size stay in memory and never reach the temporary directory; it is above every limit of a route that takes secrets.
    /// </summary>
    internal const int MemoryThresholdBytes = 128 * 1024;

    public static async Task BindAsync(HttpContext context, RequestDelegate next)
    {
        // Without step-up nothing asks for a binding: no request body is buffered or digested.
        if (context.RequestServices.GetRequiredService<IOptions<GatewayOptions>>().Value.HitLStepUp.Enabled
            && context.RequestServices.GetService<IHitLStepUpTicketContext>() is { } ticketContext)
        {
            var request = context.Request;
            var digest = await TryDigestBodyAsync(request, context.RequestAborted).ConfigureAwait(false);
            if (digest.Ok)
            {
                ticketContext.BindOperation(
                    HitLStepUpOperationPayload.HttpSurface,
                    HitLStepUpOperationPayload.ForHttp(
                        request.Method,
                        request.Path.Value ?? string.Empty,
                        request.Query.SelectMany(static q => q.Value.Select(v => new KeyValuePair<string, string>(q.Key, v ?? string.Empty))),
                        digest.Digest));
            }
        }

        await next(context).ConfigureAwait(false);
    }

    private static async Task<(bool Ok, string? Digest)> TryDigestBodyAsync(HttpRequest request, CancellationToken ct)
    {
        if (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method) || HttpMethods.IsOptions(request.Method))
        {
            return (true, null);
        }

        if (request.ContentLength is > MaxBodyBytes)
        {
            return (false, null);
        }

        var original = request.Body;
        request.EnableBuffering(MemoryThresholdBytes);
        long total = 0;
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = await request.Body.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > MaxBodyBytes)
                {
                    // Nothing will read the body twice for the digest, so the rest is passed on instead of being copied to the temporary directory.
                    request.Body.Position = 0;
                    request.Body = new ReplayThenRestStream(request.Body, total, original);
                    return (false, null);
                }

                hash.AppendData(buffer, 0, read);
            }

            return (true, Convert.ToHexString(hash.GetHashAndReset()));
        }
        catch (Exception ex) when (ex is InvalidOperationException or BadHttpRequestException)
        {
            // Refused by the server (for example the size limit of the route): the endpoint meets the same refusal and answers it. Any other
            // failure (a broken connection, a full temporary directory) ends the request: part of the body is lost, so nobody may go on with it.
            return (false, null);
        }
        finally
        {
            if (request.Body.CanSeek)
            {
                request.Body.Position = 0;
            }
        }
    }

    /// <summary>The bytes that were already read, followed by the unread rest of the request body. Forward only.</summary>
    private sealed class ReplayThenRestStream(Stream read, long readLength, Stream rest) : Stream
    {
        private long _left = readLength;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_left > 0 && buffer.Length > 0)
            {
                var count = await read.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _left)], cancellationToken).ConfigureAwait(false);
                _left -= count;
                return count > 0 ? count : throw new IOException("The buffered part of the request body is incomplete.");
            }

            return await rest.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        // The server refuses synchronous reads of a request body, and so does this stream.
        public override int Read(byte[] buffer, int offset, int count) => throw new InvalidOperationException("Read the request body asynchronously.");
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
