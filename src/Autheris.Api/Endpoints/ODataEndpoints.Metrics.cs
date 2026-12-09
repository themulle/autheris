namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Frozen;
using System.Globalization;
using System.Threading.Tasks;
using Autheris.Api.Serialization;
using Autheris.Application.OData;
using Microsoft.AspNetCore.Http;

public static partial class ODataEndpoints
{
    /// <summary>The system query options a metric entity set applies; any other one is answered with 501.</summary>
    private static readonly FrozenSet<string> MetricSystemQueryOptions =
        new[] { "$top", "$select", "$filter", "$orderby", "$format" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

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

        // A metric set is a grouped result: no row paging, no row count, no $apply/$expand (the groups are bounded by $top and the row
        // caps). Every system query option outside the metric set's own list is rejected, also one the table sets support.
        foreach (var key in query.Keys)
        {
            if (key.StartsWith('$', StringComparison.Ordinal) && !MetricSystemQueryOptions.Contains(key))
            {
                var shownKey = key.Length > 64 ? key[..64] : key;
                return ODataError(StatusCodes.Status501NotImplemented, ODataErrorCodes.NotImplemented, $"The query option '{shownKey}' is not supported for metric entity sets.");
            }
        }

        if (ParquetContentNegotiation.IsParquetRequested(context.Request) ||
            (query.TryGetValue("$format", out var format) && !format.ToString().Contains("json", StringComparison.OrdinalIgnoreCase)))
        {
            return ODataError(StatusCodes.Status501NotImplemented, ODataErrorCodes.NotImplemented, "Metric entity sets are served as OData JSON only.");
        }

        int? top = null;
        if (query.TryGetValue("$top", out var topVal))
        {
            if (!int.TryParse(topVal, NumberStyles.None, CultureInfo.InvariantCulture, out var t))
            {
                return ODataError(StatusCodes.Status400BadRequest, ODataErrorCodes.InvalidQueryOption, "The query parameter '$top' must be a non-negative integer.");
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
