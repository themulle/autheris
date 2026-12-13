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
    private static HttpContext Request()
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
        RequestCatalogNames.TryParseRoute(Request(), "semantic.orders_kpis", out var modelA).ShouldBeTrue();
        RequestCatalogNames.TryParseRoute(Request(), "semantic.orders_kpis", out var modelB).ShouldBeTrue();
        RequestCatalogNames.TryParseRoute(Request(), "products.sales.orders", out var productA).ShouldBeTrue();

        modelA.ShouldBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
        modelB.ShouldBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
        productA.ShouldBe(ProductSource.ObjectOf("sales", "orders"));
        RequestCatalogNames.Expand(Request(), new TableIdentifier("products", "sales", "orders"))
            .ShouldBe(ProductSource.ObjectOf("sales", "orders"));
    }

    [Fact]
    public void Ordinary_route_names_and_unresolved_tenant_stay_unchanged()
    {
        var shortProduct = new TableIdentifier("products", "sales", "orders");

        RequestCatalogNames.TryParseRoute(Request(), "sales.dbo.orders", out var ordinary).ShouldBeTrue();
        ordinary.ShouldBe(new TableIdentifier("sales", "dbo", "orders"));
        RequestCatalogNames.Expand(Request(), shortProduct).ShouldBe(shortProduct);
        RequestCatalogNames.TryParseRoute(Request(), "products.sales.orders", out var unresolved).ShouldBeTrue();
        unresolved.ShouldBe(shortProduct);
        RequestCatalogNames.TryParseRoute(Request(), "semantic.orders_kpis", out _).ShouldBeFalse();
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
        RequestCatalogNames.TryParseRoute(Request(), raw, out _).ShouldBeFalse();
    }
}
