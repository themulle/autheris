namespace Autheris.Tests.Integration.TestSupport;

using System;
using System.Net.Http;
using System.Threading.Tasks;

/// <summary>
/// Governance writes require a precondition: these helpers read the resource's <c>ETag</c> first and send it back in <c>If-Match</c>, the way
/// a client is expected to.
/// </summary>
internal static class PreconditionHttpExtensions
{
    /// <summary>GETs <paramref name="url"/> (without its query string) and PATCHes it with the answered entity tag.</summary>
    internal static async Task<HttpResponseMessage> PatchWithETagAsync(this HttpClient client, string url, HttpContent content)
    {
        ArgumentNullException.ThrowIfNull(client);
        var resource = url.Split('?')[0];
        using var read = await client.GetAsync(resource).ConfigureAwait(false);
        using var request = new HttpRequestMessage(HttpMethod.Patch, url) { Content = content };
        if (read.Headers.ETag is { } etag)
        {
            request.Headers.IfMatch.Add(etag);
        }

        return await client.SendAsync(request).ConfigureAwait(false);
    }
}
