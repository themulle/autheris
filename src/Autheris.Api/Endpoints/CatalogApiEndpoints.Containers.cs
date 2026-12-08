namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public static partial class CatalogApiEndpoints
{
    internal const string ContainersRouteId = "catalog.containers.list";

    internal static async Task<IResult> ListContainersAsync(
        HttpContext http,
        string? kind,
        [FromServices] IContainerCatalogService? service,
        CancellationToken ct)
    {
        ContainerKind? filter = null;
        if (!string.IsNullOrWhiteSpace(kind))
        {
            if (!TryParseContainerKind(kind, out var parsed))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The container kind is invalid.", http);
            }

            filter = parsed;
        }

        var sec = http.GetSecurityContext();
        if (!sec.IsAuthenticated || sec.TenantClaimInvalid)
        {
            return Results.Unauthorized();
        }

        if (!PageRequestBinder.TryBind(http.Request, PagingLimits.Standard, out var page, out var pageProblem))
        {
            return pageProblem!;
        }

        if (!http.TryCreateBinding(ContainersRouteId, out var binding, out var bindingProblem))
        {
            return bindingProblem!;
        }

        if (!http.TryUnwrapCursor(page.Cursor, binding, out var after, out var cursorProblem))
        {
            return cursorProblem!;
        }

        if (service is null)
        {
            return Results.Ok(new Page<ContainerTile>([], null, 0));
        }

        var result = await service.ListPageAsync(sec.TenantId, http.User, filter, after, page.Limit, ct).ConfigureAwait(false);
        return Results.Ok(new Page<ContainerTile>(result.Items, http.WrapNextCursor(result.NextKey, binding), result.TotalCount));
    }

    internal static async Task<IResult> GetContainerAsync(
        HttpContext http,
        string kind,
        Guid id,
        [FromServices] IContainerCatalogService? service,
        CancellationToken ct)
    {
        var sec = http.GetSecurityContext();
        if (!sec.IsAuthenticated || sec.TenantClaimInvalid)
        {
            return Results.Unauthorized();
        }

        // An unknown kind, an unknown id and a service that is not wired answer exactly like a missing container.
        if (service is null || !TryParseContainerKind(kind, out var parsed))
        {
            return ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Requested container was not found.", http);
        }

        var tile = await service.GetAsync(sec.TenantId, http.User, parsed, id, ct).ConfigureAwait(false);
        return tile is null
            ? ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "Requested container was not found.", http)
            : Results.Ok(tile);
    }

    private static bool TryParseContainerKind(string? value, out ContainerKind kind)
    {
        if (string.Equals(value, "domain", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "domains", StringComparison.OrdinalIgnoreCase))
        {
            kind = ContainerKind.Domain;
            return true;
        }

        if (string.Equals(value, "dataProduct", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "data-product", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "product", StringComparison.OrdinalIgnoreCase))
        {
            kind = ContainerKind.DataProduct;
            return true;
        }

        kind = default;
        return false;
    }
}
