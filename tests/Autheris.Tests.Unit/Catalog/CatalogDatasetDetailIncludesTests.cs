namespace Autheris.Tests.Unit.Catalog;

using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>REST dataset detail: opt-in <c>include=examples,lineage</c>.</summary>
public sealed class CatalogDatasetDetailIncludesTests
{
    private static readonly McpDatasetExample TopCustomers = new("Top customers", "By revenue", "{ orders { id } }", null);

    private static async Task<(int Status, JsonElement Body)> GetAsync(
        string datasetId,
        string query,
        VisibleDatasetsDiscovery discovery,
        IMcpDatasetCatalog? catalog = null,
        ILineageGraphStore? lineage = null,
        GatewayOptions? options = null)
    {
        var services = new ServiceCollection().AddLogging();
        if (catalog is not null) services.AddSingleton(catalog);
        if (lineage is not null) services.AddSingleton(lineage);
        services.AddSingleton(Options.Create(options ?? new GatewayOptions()));

        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Request.QueryString = new QueryString(query);
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "u1"), new Claim("tenant_id", "tenant-a")], "TestAuth"));

        var result = await CatalogDiscoveryApiHelpers.GetDatasetDetailAsync(
            datasetId,
            discovery,
            context,
            _ => null,
            (ctx, _) => new RequestContext(ctx.User, new TenantId("tenant-a")),
            CancellationToken.None);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context.Response.StatusCode, JsonDocument.Parse(raw).RootElement.Clone());
    }

    [Fact]
    public async Task Default_DetailHasNoExamplesOrLineage_AndReadsNeither()
    {
        var catalog = new ExamplesDatasetCatalog(TopCustomers);
        var lineage = new InMemoryLineageStore();

        var (status, body) = await GetAsync("sales.dbo.orders", "", new VisibleDatasetsDiscovery("sales.dbo.orders"), catalog, lineage);

        status.ShouldBe(200);
        body.TryGetProperty("examples", out _).ShouldBeFalse();
        body.TryGetProperty("lineage", out _).ShouldBeFalse();
        catalog.Calls.ShouldBeEmpty();
        lineage.Reads.ShouldBe(0);
    }

    [Fact]
    public async Task IncludeExamples_ReturnsDescribeExamples_NarrowedToExamples()
    {
        var catalog = new ExamplesDatasetCatalog(TopCustomers);

        var (status, body) = await GetAsync("sales.dbo.orders", "?include=examples", new VisibleDatasetsDiscovery("sales.dbo.orders"), catalog);

        status.ShouldBe(200);
        body.GetProperty("examples")[0].GetProperty("title").GetString().ShouldBe("Top customers");
        body.GetProperty("examples")[0].GetProperty("query").GetString().ShouldBe("{ orders { id } }");
        var call = catalog.Calls.ShouldHaveSingleItem();
        call.Dataset.ShouldBe("sales.dbo.orders");
        call.Narrowing!.WantsExamples.ShouldBeTrue();
        call.Narrowing.WantsColumns.ShouldBeFalse();
        call.Narrowing.WantsGraphQlBlock.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenDataset_Answers404_WithoutReadingExamplesOrLineage()
    {
        var catalog = new ExamplesDatasetCatalog(new McpDatasetExample("leak", null, "{ salaries { amount } }", null));
        var lineage = new InMemoryLineageStore(new LineageNode("hr.dbo.salaries", "Salaries", LineageNodeType.Table, []));

        var (status, _) = await GetAsync("hr.dbo.salaries", "?include=examples,lineage", new VisibleDatasetsDiscovery(), catalog, lineage);

        status.ShouldBe(404);
        catalog.Calls.ShouldBeEmpty();
        lineage.Reads.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IncludeExamples_McpAuthBypass_ServesNoExample()
    {
        var catalog = new ExamplesDatasetCatalog(TopCustomers);
        var options = new GatewayOptions { Insecure = new InsecureGettingStartedOptions { danger_bypass_mcp_auth = true } };

        var (status, body) = await GetAsync("sales.dbo.orders", "?include=examples", new VisibleDatasetsDiscovery("sales.dbo.orders"), catalog, options: options);

        status.ShouldBe(200);
        body.GetProperty("examples").GetArrayLength().ShouldBe(0);
        catalog.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task IncludeExamples_DescribeCannotSeeDataset_ReturnsEmptyList()
    {
        var catalog = new ExamplesDatasetCatalog(TopCustomers) { Known = [] };

        var (status, body) = await GetAsync("sales.dbo.orders", "?include=examples", new VisibleDatasetsDiscovery("sales.dbo.orders"), catalog);

        status.ShouldBe(200);
        body.GetProperty("examples").GetArrayLength().ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IncludeLineage_ListsOnlyVisibleDownstream()
    {
        var lineage = new InMemoryLineageStore(new LineageNode(
            "sales.dbo.orders", "Orders", LineageNodeType.Table, ["sales.dbo.invoices", "hr.dbo.salaries"], OwnerTeam: "sales", TenantId: "tenant-a"));

        var (status, body) = await GetAsync("sales.dbo.orders", "?include=lineage", new VisibleDatasetsDiscovery("sales.dbo.orders", "sales.dbo.invoices"), lineage: lineage);

        status.ShouldBe(200);
        var node = body.GetProperty("lineage");
        node.GetProperty("hasLineage").GetBoolean().ShouldBeTrue();
        node.GetProperty("ownerTeam").GetString().ShouldBe("sales");
        node.GetProperty("downstreamNodes").EnumerateArray().ShouldHaveSingleItem().GetString().ShouldBe("sales.dbo.invoices");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IncludeLineage_ListsOnlyVisibleUpstream()
    {
        var lineage = new InMemoryLineageStore(
            new LineageNode("sales.dbo.raw", "Raw", LineageNodeType.Table, ["sales.dbo.orders"], TenantId: "tenant-a"),
            new LineageNode("hr.dbo.payroll", "PayrollFeed", LineageNodeType.Table, ["sales.dbo.orders"], TenantId: "tenant-a"),
            new LineageNode("sales.dbo.orders", "Orders", LineageNodeType.Table, [], TenantId: "tenant-a"));

        var (status, body) = await GetAsync("sales.dbo.orders", "?include=lineage", new VisibleDatasetsDiscovery("sales.dbo.orders", "sales.dbo.raw"), lineage: lineage);

        status.ShouldBe(200);
        var node = body.GetProperty("lineage");
        node.GetProperty("upstreamNodes").EnumerateArray().ShouldHaveSingleItem().GetString().ShouldBe("sales.dbo.raw");
        node.GetProperty("truncated").GetBoolean().ShouldBeFalse();
        body.GetRawText().ShouldNotContain("hr.dbo.payroll");
        body.GetRawText().ShouldNotContain("PayrollFeed");
    }

    [Fact]
    public async Task IncludeLineage_NoNode_HasLineageFalse()
    {
        var (status, body) = await GetAsync("sales.dbo.orders", "?include=lineage", new VisibleDatasetsDiscovery("sales.dbo.orders"), lineage: new InMemoryLineageStore());

        status.ShouldBe(200);
        body.GetProperty("lineage").GetProperty("hasLineage").GetBoolean().ShouldBeFalse();
        body.GetProperty("lineage").TryGetProperty("name", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("?include=columns")]
    [InlineData("?include=examples&brief=true")]
    public async Task InvalidInclude_Is400(string query)
    {
        var (status, body) = await GetAsync("sales.dbo.orders", query, new VisibleDatasetsDiscovery("sales.dbo.orders"));

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
    }
}
