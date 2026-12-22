namespace Autheris.Infrastructure.Databricks;

/// <summary>
/// One pre-signed result link of an <c>EXTERNAL_LINKS</c> statement result (#2006). The URL is a credential: it is never logged,
/// put into an exception message, audit record or metric, and <see cref="ToString"/> names only the chunk.
/// </summary>
internal sealed class DatabricksExternalLink(
    int chunkIndex,
    long rowCount,
    long byteCount,
    Uri url,
    DateTimeOffset expiration,
    IReadOnlyList<KeyValuePair<string, string>> headers,
    int? nextChunkIndex)
{
    public int ChunkIndex { get; } = chunkIndex;
    public long RowCount { get; } = rowCount;
    public long ByteCount { get; } = byteCount;
    public Uri Url { get; } = url;
    public DateTimeOffset Expiration { get; } = expiration;
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; } = headers;
    public int? NextChunkIndex { get; } = nextChunkIndex;

    public override string ToString() => $"external result link of chunk {ChunkIndex}";
}

/// <summary>
/// Downloads <c>EXTERNAL_LINKS</c> result chunks from cloud storage (#2006). It uses its own <see cref="HttpClient"/>, separate from
/// the workspace client: no <c>Authorization</c> header or other gateway credential is ever set, redirects are refused, cookies are
/// not stored, and only HTTPS links to an allowlisted host are requested (checked again here, before any request). The storage
/// headers Databricks hands out with a link are forwarded only for the cloud storage prefixes <c>x-ms-</c>, <c>x-amz-</c> and
/// <c>x-goog-</c>. Failures carry the HTTP status at most, never the URL; the HttpClient logging handlers are removed at
/// registration.
/// </summary>
public sealed class DatabricksExternalLinkFetcher(HttpClient http)
{
    private static readonly string[] ForwardedHeaderPrefixes = ["x-ms-", "x-amz-", "x-goog-"];

    /// <summary>
    /// Sends the GET request for <paramref name="link"/> and returns its body; every byte read is charged to
    /// <paramref name="budget"/>, which fails the read with <see cref="DatabricksResultTooLargeException"/> once it is spent.
    /// </summary>
    internal async Task<Stream> OpenAsync(DatabricksExternalLink link, IReadOnlyList<string> allowedHosts, DatabricksByteBudget budget, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(link);
        ArgumentNullException.ThrowIfNull(budget);
        if (!DatabricksExternalLinkPolicy.IsAllowed(link.Url, allowedHosts))
        {
            throw DatabricksResultStream.Protocol("An external result link points to a location that is not allowed.");
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, link.Url);
        foreach (var (name, value) in link.Headers)
        {
            if (!IsForwardable(name, value) || !request.Headers.TryAddWithoutValidation(name, value))
            {
                throw DatabricksResultStream.Protocol("An external result link carries a header that is not allowed.");
            }
        }


        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            // The inner exception is dropped on purpose: transport and SSRF messages may quote the pre-signed URL.
            throw new DatabricksProviderException(DatabricksErrorCodes.Http, "The external result link could not be downloaded.");
        }

        try
        {
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400)
            {
                throw new DatabricksProviderException(DatabricksErrorCodes.Http, "The external result link answered with a redirect, which is never followed.");
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new DatabricksProviderException(DatabricksErrorCodes.Http, $"The external result link answered with HTTP {status}.");
            }

            if (response.Content.Headers.ContentLength is { } length && length > budget.Remaining)
            {
                throw new DatabricksResultTooLargeException();
            }

            var body = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            return new DatabricksBudgetedStream(body, response, budget);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    private static bool IsForwardable(string name, string value)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 128 || value is null || value.Length > 8192)
        {
            return false;
        }

        var prefixed = false;
        foreach (var prefix in ForwardedHeaderPrefixes)
        {
            prefixed |= name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        return prefixed &&
               !name.AsSpan().ContainsAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") &&
               !value.AsSpan().ContainsAnyInRange('\0', '\u001f') && !value.Contains('\u007f', StringComparison.Ordinal);
    }
}

/// <summary>The bytes still allowed for one streamed result (<see cref="Autheris.Domain.Options.DatabricksDataSourceOptions.MaxStreamedBytes"/>).</summary>
internal sealed class DatabricksByteBudget(long limit)
{
    private long _remaining = limit;

    public long Remaining => Interlocked.Read(ref _remaining);

    /// <summary>Thread-safe: chunks downloaded ahead charge the same budget concurrently (#2024).</summary>
    public void Charge(int bytes)
    {
        if (Interlocked.Add(ref _remaining, -bytes) < 0)
        {
            throw new DatabricksResultTooLargeException();
        }
    }

    /// <summary>Gives back bytes of a download that was discarded and will be transferred again.</summary>
    public void Refund(long bytes) => Interlocked.Add(ref _remaining, bytes);
}

/// <summary>Read-only body stream of one chunk download that charges every byte to the budget and owns the HTTP response.</summary>
internal sealed class DatabricksBudgetedStream(Stream inner, HttpResponseMessage response, DatabricksByteBudget budget) : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Charge(inner.Read(buffer, offset, count));

    public override int Read(Span<byte> buffer) => Charge(inner.Read(buffer));

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Charge(await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false));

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
        if (disposing)
        {
            inner.Dispose();
            response.Dispose();
        }

        base.Dispose(disposing);
    }

    private int Charge(int read)
    {
        budget.Charge(read);
        return read;
    }
}
