namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Explain;
using Autheris.Domain.Model;
using Autheris.GraphQL.Types;
using Shouldly;
using Xunit;

/// <summary>REST, GraphQL and MCP answer the same decisionTrace for the same caller and object, from one builder and one audience resolver.</summary>
[Trait("Category", "Security")]
public sealed class DecisionTraceChannelParityTests
{
    private sealed record Traces(IReadOnlyList<DecisionTraceEntry> Rest, IReadOnlyList<DecisionTraceEntry> GraphQl, IReadOnlyList<DecisionTraceEntry> Mcp);

    private static async Task<Traces> Run(
        TraceChannelFixture fixture)
    {
        var builder = new DecisionTraceBuilder();
        var rest = await fixture.Rest(builder).ExplainAsync(fixture.Caller(), TraceChannelFixture.RestRequest());
        var effective = fixture.Effective(builder);
        var graphQl = await new Query().MyAccessAsync(
            TraceChannelFixture.Orders.ToString(), effective, TraceChannelFixture.GraphQlAccessor(), null, CancellationToken.None);
        var mcp = await fixture.Catalog(effective).DescribeMyAccessAsync(TraceChannelFixture.User(), TraceChannelFixture.Orders.ToString());

        rest.Outcome.ShouldBe(Autheris.Application.Policy.Pdp.ExplainOutcome.Ok);
        return new Traces(rest.Explanation!.DecisionTrace, graphQl.DecisionTrace, mcp.DecisionTrace);
    }

    // Entries carry list members, so equality is judged on the serialized form (the wire shape).
    private static string Json(IReadOnlyList<DecisionTraceEntry> trace) => System.Text.Json.JsonSerializer.Serialize(trace);

    [Fact]
    public async Task DecisionTrace_Equal_AcrossRestGraphQlMcp()
    {
        var traces = await Run(new TraceChannelFixture(owner: true));
        var (rest, graphQl, mcp) = (traces.Rest, traces.GraphQl, traces.Mcp);

        rest.Select(e => e.Mechanism).ShouldBeSubsetOf(Enum.GetValues<DecisionTraceMechanism>());
        rest.Select(e => e.Mechanism).ShouldContain(DecisionTraceMechanism.RowFilter);
        rest.Select(e => e.Mechanism).ShouldContain(DecisionTraceMechanism.ColumnMasking);
        rest.Select(e => e.Mechanism).ShouldContain(DecisionTraceMechanism.TenantColumn);
        rest.Select(e => e.Mechanism).ShouldContain(DecisionTraceMechanism.RequiredFilterColumns);
        rest.Count.ShouldBeGreaterThanOrEqualTo(3);
        Json(graphQl).ShouldBe(Json(rest));
        Json(mcp).ShouldBe(Json(rest));
    }

    [Fact]
    public async Task DecisionTrace_Self_HidesVirtualFilter_IdenticallyOnEveryChannel()
    {
        var withFilter = await Run(new TraceChannelFixture(owner: false, withVirtualFilter: true));
        var withoutFilter = await Run(new TraceChannelFixture(owner: false, withVirtualFilter: false));

        withFilter.Rest.Select(e => e.Mechanism).ShouldNotContain(DecisionTraceMechanism.VirtualFilter);
        Json(withFilter.GraphQl).ShouldBe(Json(withFilter.Rest));
        Json(withFilter.Mcp).ShouldBe(Json(withFilter.Rest));
        Json(withFilter.Rest).ShouldBe(Json(withoutFilter.Rest));
    }
}
