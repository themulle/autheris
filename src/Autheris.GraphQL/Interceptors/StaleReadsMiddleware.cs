namespace Autheris.GraphQL.Interceptors;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using HotChocolate.Execution;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;

/// <summary>
/// Hot Chocolate request pipeline middleware that adds <c>extensions.staleAsOf</c> when the operation read a data product that could not be
/// refreshed: the load time of its oldest rows.
/// </summary>
public sealed class StaleReadsMiddleware
{
    private readonly RequestDelegate _next;

    public StaleReadsMiddleware(RequestDelegate next)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
    }

    public async ValueTask InvokeAsync(RequestContext context)
    {
        using var staleReads = Autheris.Application.Products.StaleReads.Collect();
        await _next(context).ConfigureAwait(false);

        if (staleReads.AsOf is { } asOf && context.Result is OperationResult result)
        {
            var extensions = result.Extensions ?? HotChocolate.Collections.Immutable.ImmutableOrderedDictionary<string, object?>.Empty;
            result.Extensions = extensions.SetItem(Autheris.Application.Products.StaleReads.FieldName, Autheris.Application.Products.StaleReads.Format(asOf));
        }
    }
}
