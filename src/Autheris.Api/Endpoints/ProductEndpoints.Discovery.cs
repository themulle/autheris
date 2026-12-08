namespace Autheris.Api.Endpoints;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Paging;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

/// <summary>Discovery, explain and usage of data products. Every answer is scoped to the caller; a hidden and an unknown product return the same 404.</summary>
public static partial class ProductEndpoints
{
    private static void MapDiscoveryRoutes(RouteGroupBuilder group)
    {
        group.MapGet("discovery", (HttpContext context, ProductDiscoveryService service) => DiscoverAsync(context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapGet("{productId}/explain", (string productId, HttpContext context, ProductDiscoveryService service) => ExplainProductAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapGet("{productId}/usage", (string productId, HttpContext context, ProductDiscoveryService service) => UsageProductAsync(productId, context, service))
            .RequireAuthorization(GatewayPolicies.ProductAccess)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
    }

    internal const string DiscoveryRouteId = "products.discovery";

    internal static Task<IResult> DiscoverAsync(HttpContext context, ProductDiscoveryService service) =>
        RunAsync(context, async caller =>
        {
            if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageProblem))
            {
                return pageProblem!;
            }

            if (!context.TryCreateBinding(DiscoveryRouteId, out var binding, out var bindingProblem))
            {
                return bindingProblem!;
            }

            if (!context.TryUnwrapCursor(page.Cursor, binding, out var after, out var cursorProblem))
            {
                return cursorProblem!;
            }

            var result = await service.ListAsync(EndpointSecurity.GetSecurityContext(context), caller, after, page.Limit, context.RequestAborted).ConfigureAwait(false);
            if (result.ScanLimitReached)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "The list is too large to page.", context);
            }

            return Results.Ok(new Page<ProductDiscoveryItem>(result.Items, context.WrapNextCursor(result.NextAfter, binding)));
        });

    private static Task<IResult> ExplainProductAsync(string productId, HttpContext context, ProductDiscoveryService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
            Results.Ok(await service.ExplainAsync(EndpointSecurity.GetSecurityContext(context), caller, schema, name, context.RequestAborted).ConfigureAwait(false))));

    private static Task<IResult> UsageProductAsync(string productId, HttpContext context, ProductDiscoveryService service) =>
        WithProductAsync(productId, context, (schema, name) => RunAsync(context, async caller =>
            Results.Ok(await service.UsageAsync(EndpointSecurity.GetSecurityContext(context), caller, schema, name, context.RequestAborted).ConfigureAwait(false))));
}
