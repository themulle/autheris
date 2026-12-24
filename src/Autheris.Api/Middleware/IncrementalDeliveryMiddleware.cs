namespace Autheris.Api.Middleware;

using Autheris.Api.Errors;
using System;
using System.IO;
using System.Threading;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Observability.IncrementalDelivery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

/// <summary>
/// F-PERF-12: Incremental Delivery Concurrency and Connection Throttling Middleware.
/// Governs streaming multipart HTTP connections and prevents connection pool exhaustion.
/// </summary>
public sealed class IncrementalDeliveryMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<IncrementalDeliveryMiddleware> _logger;

    public IncrementalDeliveryMiddleware(
        RequestDelegate next,
        ILogger<IncrementalDeliveryMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context, IIncrementalDeliveryManager? manager)
    {
        if (manager == null || !manager.IsEnabled)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var acceptHeader = context.Request.Headers.Accept.ToString();
        var isMultipartRequest = acceptHeader.Contains("multipart/mixed", StringComparison.OrdinalIgnoreCase);

        if (!isMultipartRequest)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        // A slot key, not a decision.
        var subjectId = context.User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
                        ?? context.User.FindFirst("sub")?.Value
                        ?? context.User.FindFirst("oid")?.Value;

        var clientKey = subjectId ?? context.Connection.RemoteIpAddress?.ToString() ?? "anonymous";

        if (!manager.TryAcquireStreamSlot(clientKey))
        {
            await ApiProblems.WriteTooManyRequests(context, ApiErrorCodes.IncrementalStreamLimitExceeded, "Maximum concurrent incremental delivery streams exceeded for client.", 1, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        // The configured time and chunk limits end the request: the request token is cancelled, which stops the execution and the response.
        using var limits = manager.CreateStreamTimeoutCts(context.RequestAborted);
        var originalAborted = context.RequestAborted;
        var originalBody = context.Response.Body;
        context.RequestAborted = limits.Token;
        context.Response.Body = new ChunkLimitStream(context.Response, originalBody, manager.MaxChunks, limits);
        bool ended;
        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (limits.IsCancellationRequested && !originalAborted.IsCancellationRequested)
        {
            // Reported below: the GraphQL transport may also end the request without an exception.
        }
        finally
        {
            ended = limits.IsCancellationRequested && !originalAborted.IsCancellationRequested;
            context.Response.Body = originalBody;
            context.RequestAborted = originalAborted;
            manager.ReleaseStreamSlot(clientKey);
        }

        if (!ended)
        {
            return;
        }

        _logger.LogWarning("F-PERF-12 Incremental delivery ended: the time or chunk limit was reached.");
        if (!context.Response.HasStarted)
        {
            // Nothing was delivered: an empty success would hide the limit from the client.
            context.Response.Clear();
            await ApiProblems.WriteAsync(context, StatusCodes.Status504GatewayTimeout, ApiErrorCodes.GatewayTimeout, "The request exceeded the time limit of incremental delivery.", originalAborted).ConfigureAwait(false);
        }
    }

    /// <summary>Counts the flushes of a multipart response (one per delivered chunk) and cancels the request after the limit.</summary>
    private sealed class ChunkLimitStream(HttpResponse response, Stream inner, int maxChunks, CancellationTokenSource limits) : Stream
    {
        private int _chunks;

        private void Count()
        {
            if (maxChunks > 0 && response.ContentType?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true && ++_chunks > maxChunks)
            {
                limits.Cancel();
            }
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { inner.Flush(); Count(); }
        public override async Task FlushAsync(CancellationToken cancellationToken) { await inner.FlushAsync(cancellationToken).ConfigureAwait(false); Count(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.WriteAsync(buffer, offset, count, cancellationToken);
    }
}
