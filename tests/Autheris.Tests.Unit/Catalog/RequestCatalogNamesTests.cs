namespace Autheris.Tests.Unit.Catalog;

using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;

/// <summary>Issue #1762: REST routes resolve short names with the one strict parser.</summary>
[Trait("Category", "Security")]
public sealed class RequestCatalogNamesTests
{
    private static HttpContext Request() => new DefaultHttpContext();

    [Fact]
    public void Route_short_names_resolve_to_the_catalog_identity()
    {
        RequestCatalogNames.TryParseRoute(Request(), "semantic.orders_kpis", out var model).ShouldBeTrue();
        RequestCatalogNames.TryParseRoute(Request(), "products.sales.orders", out var product).ShouldBeTrue();

        model.ShouldBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
        product.ShouldBe(ProductSource.ObjectOf("sales", "orders"));
        RequestCatalogNames.Expand(Request(), new TableIdentifier("products", "sales", "orders"))
            .ShouldBe(ProductSource.ObjectOf("sales", "orders"));
    }

    [Fact]
    public void Ordinary_route_names_stay_unchanged()
    {
        var ordinaryId = new TableIdentifier("sales", "dbo", "orders");

        RequestCatalogNames.TryParseRoute(Request(), "sales.dbo.orders", out var ordinary).ShouldBeTrue();
        ordinary.ShouldBe(ordinaryId);
        RequestCatalogNames.Expand(Request(), ordinaryId).ShouldBe(ordinaryId);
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
