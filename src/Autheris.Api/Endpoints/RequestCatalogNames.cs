namespace Autheris.Api.Endpoints;

using Autheris.Application.Catalog;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Resolves the short names of catalog objects (<c>products.&lt;schema&gt;.&lt;name&gt;</c>, <c>semantic.&lt;model&gt;</c>) on REST
/// routes with <see cref="CatalogObjectNames"/>.
/// </summary>
internal static class RequestCatalogNames
{
    /// <summary>
    /// The one strict parse of a routed dataset name (<see cref="CatalogObjectNames.TryParseStrict"/>): a <c>domain.schema.table</c> id that
    /// passes <see cref="DatasetId.TryParse"/>, or a short <c>semantic.&lt;model&gt;</c> name. False otherwise.
    /// </summary>
    public static bool TryParseRoute(HttpContext httpContext, string? raw, out TableIdentifier id) =>
        CatalogObjectNames.TryParseStrict(raw, allowBareModelName: false, out id);

    /// <summary>The catalog identity of a three-part route (<c>/{domain}/{schema}/{table}</c>).</summary>
    public static TableIdentifier Expand(HttpContext httpContext, TableIdentifier id) =>
        CatalogObjectNames.Expand(id);
}
