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
    /// <summary>The catalog identity a routed dataset name names; <paramref name="parsed"/> when the raw name is no short name.</summary>
    public static TableIdentifier Resolve(HttpContext httpContext, string? raw, TableIdentifier parsed)
    {
        var tenant = RequestTenantOrNone(httpContext);
        return CatalogObjectNames.TryParse(raw, tenant, allowBareModelName: false, out var id) && CatalogObjectNames.TryShortParts(id, out _, out _)
            ? id
            : parsed;
    }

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
