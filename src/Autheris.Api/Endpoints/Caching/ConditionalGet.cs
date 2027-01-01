namespace Autheris.Api.Endpoints.Caching;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;

/// <summary>
/// Weak-ETag and 304 handling for GET responses. The ETag is the truncated SHA-256 of the exact response body,
/// so a 304 can only confirm content the caller has already received. It must be called only after the caller
/// has been authorized and only for successful (200) bodies; error results never carry an ETag.
/// </summary>
internal static class ConditionalGet
{
    internal const int MaxIfNoneMatchLength = 4096;
    internal const int MaxIfNoneMatchCandidates = 32;
    private const int TagBytes = 16;
    private const string VaryValue = "Authorization, Cookie, Accept";

    /// <summary>
    /// The encoding Kestrel reads a request header with; null is its default (UTF-8). An entity tag may hold any byte from 0x80 (RFC 9110,
    /// obs-text). Read as UTF-8 such a tag ends the request with an empty 400 before the pipeline; read as Latin-1 it is a tag that does not match.
    /// </summary>
    internal static Encoding? RequestHeaderEncoding(string headerName) =>
        HeaderNames.IfNoneMatch.Equals(headerName, StringComparison.OrdinalIgnoreCase) || HeaderNames.IfMatch.Equals(headerName, StringComparison.OrdinalIgnoreCase)
            ? Encoding.Latin1
            : null;

    /// <summary>Answers 200 with the body and a weak ETag, or 304 without a body when If-None-Match matches.</summary>
    public static IResult Respond(HttpContext context, byte[] body, string contentType)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(body);

        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(body, hash);
        var eTag = string.Create(2 + 1 + TagBytes * 2 + 1, hash[..TagBytes], static (span, h) =>
        {
            span[0] = 'W';
            span[1] = '/';
            span[2] = '"';
            Convert.TryToHexStringLower(h, span.Slice(3), out _);
            span[^1] = '"';
        });

        var headers = context.Response.Headers;
        headers[HeaderNames.ETag] = eTag;
        headers[HeaderNames.CacheControl] = "private, no-cache";
        headers.Append(HeaderNames.Vary, VaryValue);
        headers[HeaderNames.XContentTypeOptions] = "nosniff";

        if (IfNoneMatchMatches(context.Request.Headers.IfNoneMatch.ToString(), eTag))
        {
            return Results.StatusCode(StatusCodes.Status304NotModified);
        }

        return Results.Bytes(body, contentType);
    }

    /// <summary>
    /// Executes an already authorized result into a buffer and applies <see cref="Respond"/> to a 200 body.
    /// Any other status passes through unchanged and without ETag.
    /// </summary>
    public static async Task<IResult> RespondAsync(HttpContext context, IResult inner)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(inner);

        var original = context.Response.Body;
        using var buffer = new MemoryStream();
        context.Response.Body = buffer;
        try
        {
            await inner.ExecuteAsync(context).ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }

        var status = context.Response.StatusCode;
        var contentType = context.Response.ContentType ?? "application/json";
        var bytes = buffer.ToArray();
        if (status != StatusCodes.Status200OK)
        {
            return new BufferedResult(status, contentType, bytes);
        }

        context.Response.ContentType = null;
        return Respond(context, bytes, contentType);
    }

    internal static bool IfNoneMatchMatches(string? header, string eTag)
    {
        if (string.IsNullOrEmpty(header) || header.Length > MaxIfNoneMatchLength)
        {
            return false;
        }

        var span = header.AsSpan();
        var current = StripWeak(eTag.AsSpan());
        var candidates = 0;
        while (!span.IsEmpty)
        {
            var comma = span.IndexOf(',');
            var token = (comma < 0 ? span : span[..comma]).Trim();
            span = comma < 0 ? default : span[(comma + 1)..];
            if (token.IsEmpty)
            {
                continue;
            }

            if (++candidates > MaxIfNoneMatchCandidates)
            {
                return false;
            }

            if (token.SequenceEqual("*") || StripWeak(token).SequenceEqual(current))
            {
                return true;
            }
        }

        return false;
    }

    private static ReadOnlySpan<char> StripWeak(ReadOnlySpan<char> tag) =>
        tag.StartsWith("W/", StringComparison.Ordinal) ? tag[2..] : tag;

    private sealed class BufferedResult(int status, string contentType, byte[] body) : IResult
    {
        public async Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = status;
            httpContext.Response.ContentType = contentType;
            if (body.Length > 0)
            {
                await httpContext.Response.Body.WriteAsync(body).ConfigureAwait(false);
            }
        }
    }
}
