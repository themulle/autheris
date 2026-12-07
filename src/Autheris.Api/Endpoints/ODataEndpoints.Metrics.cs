namespace Autheris.Api.Endpoints;

using System;
using System.Globalization;
using System.Threading.Tasks;
using Autheris.Api.Serialization;
using Autheris.Application.OData;
using Microsoft.AspNetCore.Http;

public static partial class ODataEndpoints
{
    /// <summary>
    /// Read-only entity set of a semantic metric (<c>/odata[/v4]/metric__{name}</c>). Returns <c>null</c> when the name is not one of the
    /// caller's metric sets, so the caller falls through to the unknown-table answer (no existence oracle).
    /// </summary>
    internal static async Task<IResult?> TryHandleMetricEntitySetRequestAsync(
        string entitySetName,
        IODataHandler odataHandler,
        HttpContext context)
    {
        if (odataHandler is not IODataMetricEntitySetHandler metrics || !ODataMetricEntitySets.HasPrefix(entitySetName))
        {
            return null;
        }

        var entitySet = await metrics.ResolveMetricEntitySetAsync(context.User, entitySetName, context.RequestAborted).ConfigureAwait(false);
        if (entitySet is null)
        {
            return null;
        }

        context.Response.Headers["OData-Version"] = "4.0";
        var query = context.Request.Query;
        if (ValidateSystemQueryOptions(query) is { } optionError)
        {
            return optionError;
        }

        // A metric set is a grouped result: no row paging and no row count (the groups are bounded by $top and the row caps).
        foreach (var unsupported in new[] { "$skip", "$count", "$inlinecount" })
        {
            if (query.ContainsKey(unsupported))
            {
                return ODataError(StatusCodes.Status501NotImplemented, "NotImplemented", $"The query option '{unsupported}' is not supported for metric entity sets.");
            }
        }

        if (ParquetContentNegotiation.IsParquetRequested(context.Request) ||
            (query.TryGetValue("$format", out var format) && !format.ToString().Contains("json", StringComparison.OrdinalIgnoreCase)))
        {
            return ODataError(StatusCodes.Status501NotImplemented, "NotImplemented", "Metric entity sets are served as OData JSON only.");
        }

        int? top = null;
        if (query.TryGetValue("$top", out var topVal))
        {
            if (!int.TryParse(topVal, NumberStyles.None, CultureInfo.InvariantCulture, out var t))
            {
                return ODataError(StatusCodes.Status400BadRequest, "InvalidQueryOption", "The query parameter '$top' must be a non-negative integer.");
            }

            top = t;
        }

        var options = new ODataMetricQueryOptions(
            top,
            query.TryGetValue("$select", out var select) ? select.ToString() : null,
            query.TryGetValue("$filter", out var filter) ? filter.ToString() : null,
            query.TryGetValue("$orderby", out var orderBy) ? orderBy.ToString() : null);

        var result = await metrics.ExecuteMetricEntitySetQueryAsync(
            context.User, ResolveServiceRoot(context), entitySet, options, context.RequestAborted).ConfigureAwait(false);

        if (result.RetryAfterSeconds is int retryAfter)
        {
            context.Response.Headers.RetryAfter = retryAfter.ToString(CultureInfo.InvariantCulture);
        }

        if (result.Truncated)
        {
            context.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        return Results.Json(result.Payload, statusCode: result.StatusCode, contentType: "application/json;odata.metadata=minimal;charset=utf-8");
    }
}
