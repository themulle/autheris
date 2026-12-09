namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;

internal static class CatalogDiscoveryApiHelpers
{
    public static async Task<IResult> ListDatasetsAsync(
        ICatalogDiscoveryService discoveryService,
        HttpContext httpContext,
        Func<HttpContext, string?> applyLanguage,
        Func<HttpContext, string?, RequestContext> createContext,
        CancellationToken ct)
    {
        try
        {
            var targetLang = applyLanguage(httpContext);
            var context = createContext(httpContext, targetLang);
            var datasets = await discoveryService.ListDatasetsAsync(context, ct).ConfigureAwait(false);
            return Results.Ok(datasets);
        }
        catch (DiscoveryStatusException ex)
        {
            return MapException(ex, httpContext);
        }
    }

    public static async Task<IResult> GetDatasetDetailAsync(
        string datasetId,
        ICatalogDiscoveryService discoveryService,
        HttpContext httpContext,
        Func<HttpContext, string?> applyLanguage,
        Func<HttpContext, string?, RequestContext> createContext,
        CancellationToken ct)
    {
        // The one strict parse (no trimming, no slash form); a short product or semantic-model name names the object of the request tenant.
        if (!RequestCatalogNames.TryParseRoute(httpContext, datasetId, out var tableId))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The dataset identifier is invalid.", httpContext);
        }

        if (!CatalogDatasetDetailIncludes.TryParse(httpContext.Request.Query, out var includes))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, CatalogDatasetDetailIncludes.InvalidMessage, httpContext);
        }

        try
        {
            var targetLang = applyLanguage(httpContext);
            var context = createContext(httpContext, targetLang);
            var detail = await discoveryService.GetDatasetDetailAsync(tableId, context, ct).ConfigureAwait(false);
            if (detail is null)
            {
                return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Requested dataset was not found.", httpContext);
            }

            var isBrief = httpContext.Request.Query.TryGetValue("brief", out var briefVal) &&
                          bool.TryParse(briefVal.ToString(), out var b) && b;
            if (isBrief && includes != CatalogDatasetDetailIncludes.Sections.None)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, CatalogDatasetDetailIncludes.InvalidMessage, httpContext);
            }

            if (isBrief)
            {
                var briefDetail = new
                {
                    dataset = detail.DatasetId,
                    domain = detail.Domain,
                    schema = detail.Schema,
                    table = detail.Table,
                    description = detail.Description,
                    sensitivity = detail.Sensitivity,
                    primaryKeys = detail.PrimaryKeys,
                    primaryKeyDirections = detail.PrimaryKeyDirections,
                    indexes = detail.Indexes,
                    requiredFilterColumns = detail.RequiredFilterColumns,
                    requiredFilterColumnGroups = detail.RequiredFilterColumnGroups,
                    size = detail.Size,
                    columns = detail.Columns.Select(c => new
                    {
                        name = c.Name,
                        type = c.Type,
                        description = c.Description,
                        isPrimaryKey = c.IsPrimaryKey,
                        isSensitive = c.Sensitivity != "Public" && c.Sensitivity != "NORMAL" && !string.IsNullOrEmpty(c.Sensitivity)
                    })
                };
                return Results.Ok(briefDetail);
            }

            if (includes != CatalogDatasetDetailIncludes.Sections.None)
            {
                detail = await CatalogDatasetDetailIncludes.ApplyAsync(detail, tableId, includes, discoveryService, context, httpContext, ct).ConfigureAwait(false);
            }

            return Results.Ok(detail);
        }
        catch (DiscoveryStatusException ex)
        {
            return MapException(ex, httpContext);
        }
    }

    public static async Task<IResult> SearchAsync(
        string? q,
        string? domain,
        int? limit,
        string? mode,
        ICatalogDiscoveryService discoveryService,
        HttpContext httpContext,
        Func<HttpContext, string?> applyLanguage,
        Func<HttpContext, string?, RequestContext> createContext,
        CancellationToken ct)
    {
        try
        {
            var targetLang = applyLanguage(httpContext);
            var context = createContext(httpContext, targetLang);
            var searchMode = mode?.ToLowerInvariant() switch
            {
                "semantic" => CatalogSearchMode.SemanticVector,
                "keyword" => CatalogSearchMode.KeywordBm25,
                _ => CatalogSearchMode.Hybrid
            };

            var query = new CatalogSearchQuery(
                QueryText: q ?? string.Empty,
                DomainFilter: domain,
                Limit: Math.Clamp(limit ?? 10, 1, 50),
                Mode: searchMode,
                Language: targetLang);

            var hits = await discoveryService.SearchCatalogDetailedAsync(query, context, ct).ConfigureAwait(false);
            return Results.Ok(hits);
        }
        catch (DiscoveryStatusException ex)
        {
            return MapException(ex, httpContext);
        }
    }

    internal static IResult MapException(DiscoveryStatusException ex, HttpContext httpContext)
    {
        var logger = (httpContext.RequestServices?.GetService(typeof(Microsoft.Extensions.Logging.ILoggerFactory)) as Microsoft.Extensions.Logging.ILoggerFactory)
            ?.CreateLogger("Autheris.Api.Endpoints.CatalogDiscoveryApiHelpers");
        if (logger is not null) Microsoft.Extensions.Logging.LoggerExtensions.LogWarning(logger, ex, "Catalog discovery request failed ({Kind}).", ex.Kind);

        return ex.Kind switch
        {
            DiscoveryFailureKind.Unauthenticated => ApiProblems.Unauthorized(
                ApiErrorCodes.Unauthorized,
                "Authentication is required for catalog discovery.",
                httpContext),
            DiscoveryFailureKind.Forbidden => ApiProblems.Forbidden(
                ApiErrorCodes.DiscoveryNotPermitted,
                "Catalog discovery is not permitted for the current caller.",
                httpContext),
            DiscoveryFailureKind.RateLimited => ApiProblems.TooManyRequests(
                ApiErrorCodes.RateLimitExceeded,
                "Catalog discovery rate limit exceeded. Retry later.",
                httpContext,
                ex.RetryAfterSeconds ?? 1),
            _ => ApiProblems.BadRequest(
                ApiErrorCodes.InvalidQuery,
                "The catalog discovery request is invalid.",
                httpContext)
        };
    }
}
