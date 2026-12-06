namespace Autheris.Tests.Unit.GraphQL;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.Catalog;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>GraphQL <c>TableMetadataDto.examples</c>: golden queries of a catalog object, filtered like <c>describe_dataset</c>.</summary>
public sealed class CatalogObjectExamplesFieldTests
{
    private static HttpContextAccessor Accessor(IMcpDatasetCatalog catalog, bool authenticated = true) => new()
    {
        HttpContext = new DefaultHttpContext
        {
            User = authenticated
                ? new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1")], "Bearer"))
                : new ClaimsPrincipal(new ClaimsIdentity()),
            RequestServices = new ServiceCollection().AddSingleton(catalog).BuildServiceProvider()
        }
    };

    private static TableMetadataDto Dto(DiscoveryObjectKind kind = DiscoveryObjectKind.Table, bool hidden = false) =>
        new() { Kind = kind, Domain = "sales", Schema = "dbo", TableName = "orders", IsHidden = hidden };

    [Fact]
    public async Task Examples_AreTheDescribeExamplesOfTheObject()
    {
        var catalog = new ExamplesDatasetCatalog(new McpDatasetExample("Top", "desc", "{ orders { id } }", "{\"n\":1}"));

        var examples = await Dto().GetExamplesAsync(Accessor(catalog), ct: CancellationToken.None);

        examples.ShouldHaveSingleItem().ShouldBe(new CatalogExample("Top", "desc", "{ orders { id } }", "{\"n\":1}"));
        var call = catalog.Calls.ShouldHaveSingleItem();
        call.Dataset.ShouldBe("sales.dbo.orders");
        call.Narrowing!.WantsExamples.ShouldBeTrue();
        call.Narrowing.WantsColumns.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Examples_HiddenObjectOrAnonymousCaller_ServeNothing()
    {
        var catalog = new ExamplesDatasetCatalog(new McpDatasetExample("leak", null, "{ orders { id } }", null));

        (await Dto(hidden: true).GetExamplesAsync(Accessor(catalog))).ShouldBeEmpty();
        (await Dto().GetExamplesAsync(Accessor(catalog, authenticated: false))).ShouldBeEmpty();
        (await Dto(DiscoveryObjectKind.Procedure).GetExamplesAsync(Accessor(catalog))).ShouldBeEmpty();
        catalog.Calls.ShouldBeEmpty();
    }
}
