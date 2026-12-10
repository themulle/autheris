namespace Autheris.Api.Endpoints;

using System.Globalization;
using Microsoft.AspNetCore.Http;

/// <summary>
/// The polling hint of the asynchronous operations (query jobs, WebSQL statements): a submit or poll answer of an operation that is
/// still queued or running carries <c>Retry-After</c>; a terminal answer carries none.
/// </summary>
internal static class AsyncOperationPolling
{
    /// <summary>Seconds a client should wait before polling an active operation again; a constant, not a setting.</summary>
    internal const int RetryAfterSeconds = 2;

    internal static void SetRetryAfterWhileActive(HttpContext httpContext, bool active)
    {
        if (active)
        {
            httpContext.Response.Headers.RetryAfter = RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        }
    }
}
