namespace Autheris.Api.Middleware;

using System;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Marks every answer that contains rows of a data product that could not be refreshed with <see cref="StaleReads.HeaderName"/>, whichever
/// endpoint and format returned them. The rows of a product are read completely before an endpoint starts its response, so the header is not late.
/// </summary>
public sealed class StaleReadsHeaderMiddleware(RequestDelegate next)
{
    private readonly RequestDelegate _next = next ?? throw new ArgumentNullException(nameof(next));

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        using var staleReads = StaleReads.Collect();
        context.Response.OnStarting(
            static state =>
            {
                var (response, collector) = ((HttpResponse, StaleReads.Collector))state;
                if (collector.AsOf is { } asOf)
                {
                    response.Headers[StaleReads.HeaderName] = StaleReads.Format(asOf);
                }

                return Task.CompletedTask;
            },
            (context.Response, staleReads));
        await _next(context).ConfigureAwait(false);
    }
}
