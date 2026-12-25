namespace Autheris.Modules.DataProducts.Endpoints;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Modules.Abstractions;
using Autheris.Modules.DataProducts.Kpi;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

/// <summary>Load KPI routes of data products. They read; the read is audited as a usage report read.</summary>
internal static class ProductKpiEndpoints
{
    internal const string ProductAccessPolicy = "ProductAccess";
    internal const string GovernanceAdminPolicy = "GovernanceAdmin";

    public static void Map(RouteGroupBuilder group)
    {
        ArgumentNullException.ThrowIfNull(group);

        group.MapGet("/products/kpis", AllAsync)
            .RequireAuthorization(GovernanceAdminPolicy)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.UsageReportRead);

        group.MapGet("/products/{productId:guid}/kpis", OneAsync)
            .RequireAuthorization(ProductAccessPolicy)
            .WithModuleAudit(AuditLevel.Summarized, AuditEventTypes.UsageReportRead);
    }

    internal static async Task<IResult> AllAsync(
        HttpContext context,
        int? days,
        [FromServices] ProductKpiService service,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        if (!ControlPlanePrivileges.IsGovernanceAdministrator(requestContext.GetSecurityContext(context)))
        {
            return requestContext.Forbidden(context);
        }

        return Results.Ok(await service.OfAllAsync(ProductKpiService.ClampWindow(days), ct).ConfigureAwait(false));
    }

    internal static async Task<IResult> OneAsync(
        HttpContext context,
        Guid productId,
        int? days,
        [FromServices] ProductKpiService service,
        [FromServices] IDataProductRepository products,
        [FromServices] IModuleRequestContext requestContext,
        CancellationToken ct)
    {
        var caller = requestContext.GetSecurityContext(context);
        var product = await products.GetProductByIdAsync(productId, ct).ConfigureAwait(false);

        // A product the caller does not own is answered like a product that does not exist.
        var mayRead = product is not null
            && (ControlPlanePrivileges.IsGovernanceAdministrator(caller) || (product.OwnerGroupSid is { } owner && caller.GroupSids.Contains(owner)));
        if (!mayRead)
        {
            return requestContext.NotFound("The product was not found.", context);
        }

        return Results.Ok(await service.OfProductAsync(product!, ProductKpiService.ClampWindow(days), ct).ConfigureAwait(false));
    }
}
