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

        request.EnableBuffering();
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[16 * 1024];
            long total = 0;
            int read;
            while ((read = await request.Body.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > MaxBodyBytes)
                {
                    return (false, null);
                }

                hash.AppendData(buffer, 0, read);
            }

            return (true, Convert.ToHexString(hash.GetHashAndReset()));
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or BadHttpRequestException)
        {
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
}
