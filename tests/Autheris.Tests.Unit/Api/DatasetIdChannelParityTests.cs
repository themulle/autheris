namespace Autheris.Tests.Unit.Api;

using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

/// <summary>One strict dataset address parser on every channel: padded, slash-form and malformed ids are refused alike (REST 400, MCP parse failure) before any lookup, and the input is never echoed.</summary>
[Trait("Category", "Security")]
public sealed class DatasetIdChannelParityTests
{
    public static TheoryData<string> Malformed =>
    [
        " sales.dbo.orders",
        "sales.orders",
        "sales.dbo.orders ",
        "sales/dbo/orders",
        "sales.dbo.orders.extra",
        "sales..orders",
        "sales.dbo.or%64ers",
        "sales.dbo.orders\n",
        "sales.dbo.o?rders",
    ];

    private static DefaultHttpContext Ctx()
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<(int Status, string Body)> RunAsync(DefaultHttpContext ctx, IResult result)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public void Mcp_Parser_Refuses_What_Rest_Refuses(string raw)
    {
        McpDatasetCatalog.TryParseDatasetId(raw, out _).ShouldBeFalse();
        Autheris.Domain.Common.DatasetId.TryParse(raw, out _).ShouldBeFalse();
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    [InlineData(" semantic.orders_kpis")]
    [InlineData("semantic.orders_kpis ")]
    [InlineData("products.sales.orders ")]
    public void Short_Name_Parsers_Refuse_Alike_On_Rest_And_Mcp(string raw)
    {
        var principal = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim("tenant_id", "tenant-a")], "MCP"));
        var ctx = Ctx();
        ctx.Items[Autheris.Domain.Security.SecurityPrincipalContext.TenantIdItemKey] = new Autheris.Domain.Common.TenantId("tenant-a");

        McpDatasetCatalog.TryParseDatasetFor(principal, raw, out _).ShouldBeFalse();
        RequestCatalogNames.TryParseRoute(ctx, raw, out _).ShouldBeFalse();
    }

    [Fact]
    public void Mcp_Parser_Accepts_The_Canonical_Form_Unchanged()
    {
        McpDatasetCatalog.TryParseDatasetId("sales.dbo.orders", out var id).ShouldBeTrue();

        id.ToString().ShouldBe("sales.dbo.orders");
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task Sample_Rows_Returns_400_Before_Any_Lookup_Without_Echo(string raw)
    {
        var calls = 0;
        var catalog = NullFake.Create<IMcpDatasetCatalog>((_, _) => { calls++; return NullFake.UseDefault; });
        var gate = NullFake.Create<IDataSourceTransportGate>((_, _) => { calls++; return NullFake.UseDefault; });
        var ctx = Ctx();

        var (status, body) = await RunAsync(ctx, await QueryAnalysisAndProfilingEndpoints.HandleSampleRowsAsync(raw, null, ctx, catalog, gate, default));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("dbo");
        calls.ShouldBe(0);
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task Dataset_Detail_Returns_400_Before_Any_Lookup_Without_Echo(string raw)
    {
        var calls = 0;
        var discovery = NullFake.Create<ICatalogDiscoveryService>((_, _) => { calls++; return NullFake.UseDefault; });
        var ctx = Ctx();

        var result = await CatalogDiscoveryApiHelpers.GetDatasetDetailAsync(
            raw, discovery, ctx, _ => null, (_, _) => default!, default);
        var (status, body) = await RunAsync(ctx, result);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("dbo");
        calls.ShouldBe(0);
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task GraphQl_Table_Arguments_Refuse_What_Rest_Refuses_Without_Echo(string raw)
    {
        var accessor = Autheris.Tests.Unit.GraphQL.ConsentRequestPagesGraphQlTests.AccessorFor("S-USER-1");
        var calls = 0;
        var explanation = NullFake.Create<Autheris.Application.Governance.Interfaces.IEffectiveAccessExplanationService>((_, _) => { calls++; return NullFake.UseDefault; });
        var grantList = NullFake.Create<Autheris.Application.Governance.Grants.IGrantListService>((_, _) => { calls++; return NullFake.UseDefault; });
        var query = new Autheris.GraphQL.Types.Query();

        var mine = await Should.ThrowAsync<HotChocolate.GraphQLException>(() => query.MyAccessAsync(raw, explanation, accessor));
        var active = await Should.ThrowAsync<HotChocolate.GraphQLException>(() => query.MyActiveConsentsAsync(
            raw, null, null, grantList, Autheris.Tests.Unit.GraphQL.ConsentRequestPagesGraphQlTests.Codec, null!, accessor));

        foreach (var ex in new[] { mine, active })
        {
            ex.Errors[0].Message.ShouldNotContain("dbo");
        }

        calls.ShouldBe(0);
    }
}
