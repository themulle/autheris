namespace Autheris.Tests.Unit.Policy.Explain;

using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Pdp;
using Autheris.GraphQL.Types;
using HotChocolate;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>When the decision trace cannot be produced the whole explanation fails: no partial payload, no exception message.</summary>
[Trait("Category", "Security")]
public sealed class DecisionTraceChannelFailClosedTests
{
    private static async Task<(int Status, string Body)> Render(ExplainOutcome outcome)
    {
        var services = new ServiceCollection().AddLogging().AddOptions().BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services, TraceIdentifier = "trace-fixed" };
        context.Response.Body = new System.IO.MemoryStream();
        await Autheris.Api.Endpoints.AuthorizationExplainEndpoints.ToResult(outcome, null, context).ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, await new System.IO.StreamReader(context.Response.Body).ReadToEndAsync());
    }

    [Fact]
    public async Task Rest_Returns503_AndNoTrace_WhenBuilderThrows()
    {
        var fixture = new TraceChannelFixture();
        var result = await fixture.Rest(new ThrowingTraceBuilder(new DecisionTraceUnavailableException(Autheris.Domain.Model.DecisionTraceMechanism.RowFilter)))
            .ExplainAsync(fixture.Caller(), TraceChannelFixture.RestRequest());

        result.Outcome.ShouldBe(ExplainOutcome.TraceUnavailable);
        result.Explanation.ShouldBeNull();
        var (status, body) = await Render(result.Outcome);
        status.ShouldBe(503);
        body.ShouldNotContain("decisionTrace");
    }

    [Fact]
    public async Task Rest_Returns503_WhenBuilderMissing()
    {
        var fixture = new TraceChannelFixture();

        var result = await fixture.Rest(builder: null).ExplainAsync(fixture.Caller(), TraceChannelFixture.RestRequest());

        result.Outcome.ShouldBe(ExplainOutcome.TraceUnavailable);
        result.Explanation.ShouldBeNull();
        (await Render(result.Outcome)).Status.ShouldBe(503);
    }

    [Fact]
    public async Task GraphQl_ReturnsExplainTraceUnavailable_AndNoData()
    {
        var fixture = new TraceChannelFixture();
        var service = fixture.Effective(new ThrowingTraceBuilder());

        var ex = await Should.ThrowAsync<GraphQLException>(() => new Query().MyAccessAsync(
            TraceChannelFixture.Orders.ToString(), service, TraceChannelFixture.GraphQlAccessor(), null, CancellationToken.None));

        ex.Errors.Select(e => e.Code).ShouldBe(["EXPLAIN_TRACE_UNAVAILABLE"]);
        ex.Message.ShouldNotContain(ThrowingTraceBuilder.Canary);
        ex.Errors.ShouldAllBe(e => !e.Message.Contains(ThrowingTraceBuilder.Canary));
    }

    [Fact]
    public async Task Mcp_ReturnsExplainTraceUnavailable_NoPartialPayload()
    {
        var fixture = new TraceChannelFixture();
        var executor = fixture.McpExecutor(fixture.Effective(new ThrowingTraceBuilder(new DecisionTraceUnavailableException())));

        var json = await executor.ExecuteOperationAsync(
            McpDatasetTools.Definitions().Single(t => t.Name == McpDatasetTools.DescribeMyAccess),
            $$"""{"dataset":"{{TraceChannelFixture.Orders}}"}""",
            TraceChannelFixture.Session());

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetProperty("code").GetString().ShouldBe("EXPLAIN_TRACE_UNAVAILABLE");
        json.ShouldNotContain("decisionTrace");
        json.ShouldNotContain("allowedColumns");
        json.ShouldNotContain("ssn");
    }

    [Fact]
    public async Task Rest_503Body_DoesNotContainExceptionMessage()
    {
        var fixture = new TraceChannelFixture();
        var result = await fixture.Rest(new ThrowingTraceBuilder()).ExplainAsync(fixture.Caller(), TraceChannelFixture.RestRequest());

        result.Outcome.ShouldBe(ExplainOutcome.TraceUnavailable);
        var (status, body) = await Render(result.Outcome);
        status.ShouldBe(503);
        body.ShouldNotContain(ThrowingTraceBuilder.Canary);
        body.ShouldContain("Access explanation is temporarily unavailable.");
    }
}
