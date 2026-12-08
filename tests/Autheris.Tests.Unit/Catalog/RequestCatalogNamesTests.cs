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
        RequestCatalogNames.TryParseRoute(Request(tenantA), "semantic.orders_kpis", out var modelA).ShouldBeTrue();
        RequestCatalogNames.TryParseRoute(Request(tenantB), "semantic.orders_kpis", out var modelB).ShouldBeTrue();
        RequestCatalogNames.TryParseRoute(Request(tenantA), "products.sales.orders", out var productA).ShouldBeTrue();

        modelA.ShouldBe(SemanticVirtualTables.IdentifierFor(tenantA, "orders_kpis"));
        modelB.ShouldBe(SemanticVirtualTables.IdentifierFor(tenantB, "orders_kpis"));
        productA.ShouldBe(ProductSource.ObjectOf(tenantA, "sales", "orders"));
        RequestCatalogNames.Expand(Request(tenantA), new TableIdentifier("products", "sales", "orders"))
            .ShouldBe(ProductSource.ObjectOf(tenantA, "sales", "orders"));
    }

    [Fact]
    public void Ordinary_route_names_and_unresolved_tenant_stay_unchanged()
    {
        var shortProduct = new TableIdentifier("products", "sales", "orders");

        RequestCatalogNames.TryParseRoute(Request(new TenantId("tenant-a")), "sales.dbo.orders", out var ordinary).ShouldBeTrue();
        ordinary.ShouldBe(new TableIdentifier("sales", "dbo", "orders"));
        RequestCatalogNames.Expand(Request(null), shortProduct).ShouldBe(shortProduct);
        RequestCatalogNames.TryParseRoute(Request(null), "products.sales.orders", out var unresolved).ShouldBeTrue();
        unresolved.ShouldBe(shortProduct);
        RequestCatalogNames.TryParseRoute(Request(null), "semantic.orders_kpis", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("sales.orders")]
    [InlineData(" semantic.orders_kpis")]
    [InlineData("semantic.orders_kpis ")]
    [InlineData("semantic. orders_kpis")]
    [InlineData("semantic/orders_kpis")]
    [InlineData("semantic.orders%5Fkpis")]
    [InlineData("orders_kpis")]
    [InlineData(" products.sales.orders")]
    public void Short_names_follow_the_one_strict_parser(string raw)
    {
        RequestCatalogNames.TryParseRoute(Request(new TenantId("tenant-a")), raw, out _).ShouldBeFalse();
    }
}
