namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Services;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#1556 A5: MCP query_metrics and every MCP row array are held to Mcp:MaxResultRows.</summary>
public sealed class McpQueryMetricsRowCapTests
{
    private static readonly ClaimsPrincipal User = new(new ClaimsIdentity([new Claim("sub", "u1")], "test"));

    private static MetricQueryResult Result(int groups, bool truncated) => new(
        Metrics: ["revenue"],
        ManifestVersion: "1.0",
        Groups: Enumerable.Range(0, groups)
            .Select(i => new AggregationGroupRow(new Dictionary<string, object?> { ["region"] = $"r{i}" }, 10, new Dictionary<string, object?> { ["revenue"] = i }))
            .ToList(),
        Totals: null,
        Metadata: new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, truncated),
        MetricDefinitions: new Dictionary<string, MetricDefinitionSummary>());

    private static (ISemanticMetricQueryService Service, List<MetricQueryRequest> Seen) Service(Func<MetricQueryRequest, MetricQueryResult> answer)
    {
        var seen = new List<MetricQueryRequest>();
        var service = Substitute.For<ISemanticMetricQueryService>();
        service.QueryMetricsAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<MetricQueryRequest>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var request = ci.Arg<MetricQueryRequest>();
                seen.Add(request);
                return Task.FromResult(answer(request));
            });
        return (service, seen);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QueryMetrics_LimitAboveCap_IsClampedBeforeExecution()
    {
        var (service, seen) = Service(r => Result(r.Limit!.Value, truncated: true));

        var json = await McpSemanticTools.ExecuteQueryMetricsAsync(service, User, "{\"metrics\":[\"revenue\"],\"groupBy\":[\"region\"],\"limit\":5000}", rowCap: 20);

        seen.Single().Limit.ShouldBe(20);
        var node = JsonNode.Parse(json)!.AsObject();
        node["groups"]!.AsArray().Count.ShouldBe(20);
        node["truncated"]!.GetValue<bool>().ShouldBeTrue();
        node["rowCap"]!.GetValue<int>().ShouldBe(20);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("{\"metrics\":[\"revenue\"]}")]
    [InlineData("{\"metrics\":[\"revenue\"],\"limit\":0}")]
    [InlineData("{\"metrics\":[\"revenue\"],\"limit\":-3}")]
    public async Task QueryMetrics_NoLimit_UsesCap(string args)
    {
        var (service, seen) = Service(_ => Result(3, truncated: false));

        await McpSemanticTools.ExecuteQueryMetricsAsync(service, User, args, rowCap: 25);

        seen.Single().Limit.ShouldBe(25);
    }

    [Fact]
    public async Task QueryMetrics_SmallerClientLimit_IsKept_AndClientCutIsNotFlaggedAsCap()
    {
        var (service, seen) = Service(_ => Result(5, truncated: true));

        var json = await McpSemanticTools.ExecuteQueryMetricsAsync(service, User, "{\"metrics\":[\"revenue\"],\"limit\":5}", rowCap: 20);

        seen.Single().Limit.ShouldBe(5);
        JsonNode.Parse(json)!.AsObject().ContainsKey("rowCap").ShouldBeFalse();
    }

    [Fact]
    public async Task QueryMetrics_ResultWithinCap_CarriesNoTopLevelTruncation()
    {
        var (service, _) = Service(_ => Result(3, truncated: false));

        var json = await McpSemanticTools.ExecuteQueryMetricsAsync(service, User, "{\"metrics\":[\"revenue\"]}", rowCap: 20);

        var node = JsonNode.Parse(json)!.AsObject();
        node.ContainsKey("truncated").ShouldBeFalse();
        node["groups"]!.AsArray().Count.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void TrimRows_Groups_CutToCapAndFlagged()
    {
        var json = JsonSerializer.Serialize(new
        {
            groups = Enumerable.Range(0, 50).Select(i => new { region = $"r{i}" }).ToArray(),
            metadata = new { truncated = false },
        });

        var trimmed = JsonNode.Parse(McpRowCap.TrimRows(json, 10))!.AsObject();

        trimmed["groups"]!.AsArray().Count.ShouldBe(10);
        trimmed["truncated"]!.GetValue<bool>().ShouldBeTrue();
        trimmed["rowCap"]!.GetValue<int>().ShouldBe(10);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Data", "Count")]
    [InlineData("Rows", "RowCount")]
    public void TrimRows_PascalCaseDataKey_IsTrimmed(string arrayName, string countName)
    {
        // invoke_api serializes the REST envelope and the SQL result without a naming policy.
        var json = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            [arrayName] = Enumerable.Range(0, 30).Select(i => new { id = i }).ToArray(),
            [countName] = 30,
            ["Next"] = "cursor",
        });

        var trimmed = JsonNode.Parse(McpRowCap.TrimRows(json, 7))!.AsObject();

        trimmed[arrayName]!.AsArray().Count.ShouldBe(7);
        trimmed[countName]!.GetValue<int>().ShouldBe(7);
        trimmed.ContainsKey("Next").ShouldBeFalse();
        trimmed["truncated"]!.GetValue<bool>().ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvokeApi_DataLimitAboveCap_IsClampedBeforeTheRead()
    {
        var data = Substitute.For<Autheris.Application.DataSources.Interfaces.IGovernedDataQueryService>();
        Autheris.Domain.Model.DatasetQueryRequest? seen = null;
        data.ExecuteQueryAsync(Arg.Any<Autheris.Domain.Model.DatasetQueryRequest>(), Arg.Any<Autheris.Domain.Model.RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                seen = ci.Arg<Autheris.Domain.Model.DatasetQueryRequest>();
                return Task.FromResult(new Autheris.Domain.Model.DatasetQueryEnvelope("sales.dbo.orders", 0, 0, seen.Limit, false, [], []));
            });
        var options = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
        {
            Mcp = new Autheris.Domain.Options.McpOptions { MaxResultRows = 12 },
        });
        var dispatcher = new ApiDispatcherService(dataQueryService: data, gatewayOptions: options);

        await dispatcher.InvokeApiAsync(
            "/api/v1/data/sales/dbo/orders", "GET", new Dictionary<string, object?> { ["limit"] = 900 });

        seen.ShouldNotBeNull();
        seen!.Limit.ShouldBe(12);
    }
}
