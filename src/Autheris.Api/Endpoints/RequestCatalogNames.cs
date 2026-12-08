namespace Autheris.Api.Endpoints;

using System;
using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Resolves the short names of tenant-scoped catalog objects (<c>products.&lt;schema&gt;.&lt;name&gt;</c>, <c>semantic.&lt;model&gt;</c>) on REST
/// routes with <see cref="CatalogObjectNames"/>, for the server-resolved request tenant only (the claim tenant, or the <c>X-Tenant-ID</c> tenant
/// of a canonical ClusterAdmin). An unresolvable tenant resolves no short name, so the name stays unknown.
/// </summary>
internal static class RequestCatalogNames
{
    /// <summary>
    /// The one strict parse of a routed dataset name (<see cref="CatalogObjectNames.TryParseStrict"/>): a <c>domain.schema.table</c> id that
    /// passes <see cref="DatasetId.TryParse"/>, or a short <c>semantic.&lt;model&gt;</c> name, resolved for the request tenant. False otherwise.
    /// </summary>
    public static bool TryParseRoute(HttpContext httpContext, string? raw, out TableIdentifier id) =>
        CatalogObjectNames.TryParseStrict(raw, RequestTenantOrNone(httpContext), allowBareModelName: false, out id);

    /// <summary>The catalog identity of a three-part route (<c>/{domain}/{schema}/{table}</c>) for the request tenant.</summary>
    public static TableIdentifier Expand(HttpContext httpContext, TableIdentifier id) =>
        CatalogObjectNames.Expand(id, RequestTenantOrNone(httpContext));

    private static TenantId RequestTenantOrNone(HttpContext httpContext)
    {
        try
        {
            return EndpointSecurity.GetRequestTenant(httpContext);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return default;
        }
    }
}
