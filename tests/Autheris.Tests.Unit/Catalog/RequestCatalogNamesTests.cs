namespace Autheris.Tests.Unit.Catalog;

using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>Issue #1762: REST routes resolve short names with the server-resolved request tenant only.</summary>
[Trait("Category", "Security")]
public sealed class RequestCatalogNamesTests
{
    private static HttpContext Request(TenantId? tenant)
    {
        var context = new DefaultHttpContext();
        if (tenant is { } t)
        {
            context.Items[SecurityPrincipalContext.TenantIdItemKey] = t;
        }

        return context;
    }

    [Fact]
    public void Route_short_names_resolve_in_the_request_tenant()
    {
        var tenantA = new TenantId("tenant-a");
        var tenantB = new TenantId("tenant-b");
        DatasetId.TryParse("semantic.orders_kpis", out var parsedModel).ShouldBeTrue();

        RequestCatalogNames.Resolve(Request(tenantA), "semantic.orders_kpis", parsedModel)
            .ShouldBe(SemanticVirtualTables.IdentifierFor(tenantA, "orders_kpis"));
        RequestCatalogNames.Resolve(Request(tenantB), "semantic.orders_kpis", parsedModel)
            .ShouldBe(SemanticVirtualTables.IdentifierFor(tenantB, "orders_kpis"));
        RequestCatalogNames.Expand(Request(tenantA), new TableIdentifier("products", "sales", "orders"))
            .ShouldBe(ProductSource.ObjectOf(tenantA, "sales", "orders"));
    }

    [Fact]
    public void Ordinary_route_names_and_unresolved_tenant_stay_unchanged()
    {
        DatasetId.TryParse("sales.orders", out var twoPart).ShouldBeTrue();
        var shortProduct = new TableIdentifier("products", "sales", "orders");

        RequestCatalogNames.Resolve(Request(new TenantId("tenant-a")), "sales.orders", twoPart).ShouldBe(twoPart);
        RequestCatalogNames.Expand(Request(null), shortProduct).ShouldBe(shortProduct);
    }
}
