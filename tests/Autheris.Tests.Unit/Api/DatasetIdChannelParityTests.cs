namespace Autheris.Tests.Unit.Api;

using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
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
        var catalog = Substitute.For<IMcpDatasetCatalog>();
        var gate = Substitute.For<IDataSourceTransportGate>();
        var ctx = Ctx();

        var (status, body) = await RunAsync(ctx, await QueryAnalysisAndProfilingEndpoints.HandleSampleRowsAsync(raw, null, ctx, catalog, gate, default));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("dbo");
        catalog.ReceivedCalls().ShouldBeEmpty();
        gate.ReceivedCalls().ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Malformed))]
    public async Task Dataset_Detail_Returns_400_Before_Any_Lookup_Without_Echo(string raw)
    {
        var discovery = Substitute.For<ICatalogDiscoveryService>();
        var ctx = Ctx();

        var result = await CatalogDiscoveryApiHelpers.GetDatasetDetailAsync(
            raw, discovery, ctx, _ => null, (_, _) => default!, default);
        var (status, body) = await RunAsync(ctx, result);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        body.ShouldNotContain("dbo");
        discovery.ReceivedCalls().ShouldBeEmpty();
    }
}
