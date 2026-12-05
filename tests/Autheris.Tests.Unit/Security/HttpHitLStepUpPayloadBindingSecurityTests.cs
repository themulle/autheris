using System.Text.Json;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Olap;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

[Trait("Category", "Security")]
public sealed class HttpHitLStepUpPayloadBindingSecurityTests
{
    private static readonly TableIdentifier Table = new("pg", "hr", "salaries");

    private static TableFilterClause Filter(object? value, string name = "@p0") =>
        new("\"dept\" = @p0", new Dictionary<string, object?> { [name] = value }, ["id"]);

    private static string TablePayload(
        TableFilterClause? filter = null,
        IReadOnlyDictionary<string, object?>? args = null) =>
        GatewayExecutionService.BuildTableStepUpPayload(Table, null, filter, null, 10, 0, false, args);

    [Fact]
    public async Task GatewayTableTicket_ApprovedForFilterValueA_IsChallengedAgainForValueB()
    {
        var fx = new HitLHttpTestFixture();
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, filter: Filter("A")));
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");

        // The approved ticket does not carry over to another filter value.
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, TicketOf(challenge), Filter("B")));

        // Without a ticket the changed value is challenged again with a distinct ticket.
        var again = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, filter: Filter("B")));
        again.TicketId.ShouldNotBe(challenge.TicketId);
    }

    [Fact]
    public async Task GatewayTableTicket_ApprovedRequest_ReplaysOnceWithSameFilterValue()
    {
        var fx = new HitLHttpTestFixture();
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, filter: Filter("A")));
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");

        var page = await fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, TicketOf(challenge), Filter("A"));
        page.Rows.Count.ShouldBe(1);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, TicketOf(challenge), Filter("A")));
    }

    [Fact]
    public async Task StepUpPayloads_NeverAppearInLogsOrAudit()
    {
        const string secretValue = "TOP-SECRET-FILTER-VALUE-7731";
        var fx = new HitLHttpTestFixture();
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeFlatTablePageAsync(fx.AgentAlice, HitLHttpTestFixture.SecretTable, filter: Filter(secretValue)));

        challenge.Message.ShouldNotContain(secretValue);
        JsonSerializer.Serialize(fx.AuditRepo.Entries).ShouldNotContain(secretValue);
        JsonSerializer.Serialize(fx.ApprovalService.GetPendingTickets()).ShouldNotContain(secretValue);
        fx.EnforcerLogger.Lines.ShouldNotContain(static l => l.Contains(secretValue, StringComparison.Ordinal));
        fx.ApprovalLogger.Lines.ShouldNotContain(static l => l.Contains(secretValue, StringComparison.Ordinal));
    }

    [Fact]
    public void BuildTableStepUpPayload_DifferentQueryArguments_ProduceDifferentPayloads()
    {
        var a = TablePayload(args: new Dictionary<string, object?> { ["k"] = "x" });
        var b = TablePayload(args: new Dictionary<string, object?> { ["k"] = "y" });
        var none = TablePayload();

        a.ShouldNotBe(b);
        a.ShouldNotBe(none);
        a.ShouldStartWith("v2|");
    }

    [Fact]
    public void BuildTableStepUpPayload_ParameterTypeChange_ProducesDifferentPayload() =>
        TablePayload(Filter(1)).ShouldNotBe(TablePayload(Filter("1")));

    [Fact]
    public void BuildTableStepUpPayload_MissingOptionalInputs_RenderNoneOrNull()
    {
        var payload = GatewayExecutionService.BuildTableStepUpPayload(Table, null, null, null, null, null, false, null);
        payload.ShouldContain("|w=none|o=null|first=null|after=null|count=0|args=0:");
    }

    [Fact]
    public void AggregationPayload_WhereParameterValueChange_ChangesPayload()
    {
        var a = GovernedAggregationService.BuildAggregationStepUpPayload(new AggregationQuery(Table, Where: Filter("A")));
        var b = GovernedAggregationService.BuildAggregationStepUpPayload(new AggregationQuery(Table, Where: Filter("B")));
        a.ShouldNotBe(b);
        a.ShouldStartWith("v2|");
    }

    [Fact]
    public void AggregationPayload_MinGroupSizeOverrideChange_ChangesPayload()
    {
        var baseQuery = new AggregationQuery(Table);
        var basePayload = GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery);
        GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery with { MinGroupSizeOverride = 1 }).ShouldNotBe(basePayload);
        GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery with { SmallGroupStrategyOverride = SmallGroupStrategy.Suppress }).ShouldNotBe(basePayload);
        GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery with { OrderBy = [new TableOrderBy("a")] }).ShouldNotBe(basePayload);
        GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery with { TimeBuckets = [new TimeBucketSpecification("ts", TimeBucketInterval.Day)] }).ShouldNotBe(basePayload);
    }

    [Fact]
    public void AggregationPayload_ExcludedFields_DoNotChangePayload()
    {
        var baseQuery = new AggregationQuery(Table);
        var basePayload = GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery);
        GovernedAggregationService.BuildAggregationStepUpPayload(baseQuery with { Transport = "rest", BypassTableConsent = true }).ShouldBe(basePayload);
    }

    [Fact]
    public void TreePayload_InListValuesChange_ChangesPayload()
    {
        static string Payload(params string[] values) =>
            GovernedTreeQueryService.BuildTreeStepUpPayload(
                new TreeQueryNode(Table, ["id"]) { Where = new TreeComparison("dept", TreeFilterOperator.In, values) });

        Payload("a", "b").ShouldNotBe(Payload("a", "c"));
        Payload("a", "b").ShouldNotBe(Payload("a", "b", "c"));
        Payload("a", "b").ShouldNotContain("String[]");
    }

    [Fact]
    public void TreePayload_StringValueWithDelimiters_DoesNotCollide()
    {
        var single = new TreeQueryNode(Table, ["id"])
        {
            Where = new TreeAndFilter([new TreeComparison("a", TreeFilterOperator.Eq, "1,b:Eq:2")])
        };
        var split = new TreeQueryNode(Table, ["id"])
        {
            Where = new TreeAndFilter([
                new TreeComparison("a", TreeFilterOperator.Eq, "1"),
                new TreeComparison("b", TreeFilterOperator.Eq, "2")])
        };

        GovernedTreeQueryService.BuildTreeStepUpPayload(single).ShouldNotBe(GovernedTreeQueryService.BuildTreeStepUpPayload(split));
    }

    [Fact]
    public void DataQueryPayload_PipeInFilter_DoesNotCollideWithOrderBy()
    {
        var a = GovernedDataQueryService.BuildDataQueryStepUpPayload(new DatasetQueryRequest(Table, FilterExpression: "a|b", OrderBy: "c"));
        var b = GovernedDataQueryService.BuildDataQueryStepUpPayload(new DatasetQueryRequest(Table, FilterExpression: "a", OrderBy: "b|c"));
        a.ShouldNotBe(b);
    }

    [Fact]
    public void OlapPayload_LimitChange_ChangesPayload()
    {
        var a = OlapStagingService.BuildOlapStepUpPayload(new OlapQueryCommand("SELECT 1", Limit: 10));
        var b = OlapStagingService.BuildOlapStepUpPayload(new OlapQueryCommand("SELECT 1", Limit: 11));
        var none = OlapStagingService.BuildOlapStepUpPayload(new OlapQueryCommand("SELECT 1"));
        a.ShouldNotBe(b);
        a.ShouldNotBe(none);
    }

    private static string TicketOf(HitLStepUpRequiredException ex) => ex.TicketId;

    private static TreeQueryNode TreeWithArgs(params (string Name, object? Value)[] args) =>
        new(Table, ["id"])
        {
            OperationArguments = args.Length == 0 ? null : args.ToDictionary(static a => a.Name, static a => a.Value, StringComparer.OrdinalIgnoreCase)
        };

    [Fact]
    public async Task SEC_TreeStepUp_TicketForOperationArgumentsA_RejectedForArgumentsB()
    {
        var fx = new HitLHttpTestFixture();
        var rootA = new TreeQueryNode(HitLHttpTestFixture.SecretTable, ["salary"])
        {
            OperationArguments = new Dictionary<string, object?> { ["region"] = "A" }
        };
        var rootB = new TreeQueryNode(HitLHttpTestFixture.SecretTable, ["salary"])
        {
            OperationArguments = new Dictionary<string, object?> { ["region"] = "B" }
        };

        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, rootA, opId: "op-a1"));
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");

        // The approved ticket does not carry over to other operation arguments.
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, rootB, opId: "op-b1", ticketId: challenge.TicketId));

        // Without a ticket the changed arguments are challenged again with a distinct ticket.
        var again = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, rootB, opId: "op-b2"));
        again.TicketId.ShouldNotBe(challenge.TicketId);
    }

    [Fact]
    public async Task SEC_TreeStepUp_TicketForOperationArguments_IsAcceptedForIdenticalArguments()
    {
        var fx = new HitLHttpTestFixture();
        TreeQueryNode Root() => new(HitLHttpTestFixture.SecretTable, ["salary"])
        {
            OperationArguments = new Dictionary<string, object?> { ["region"] = "A" }
        };

        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.InvokeGraphQlTreeAsync(fx.AgentAlice, Root(), opId: "op-s1"));
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");

        // A ticket is bound to the approved payload; replaying the same arguments must not be refused as a payload mismatch.
        var ex = await Record.ExceptionAsync(() => fx.InvokeGraphQlTreeAsync(fx.AgentAlice, Root(), opId: "op-s2", ticketId: challenge.TicketId));
        (ex is GatewayForbiddenException { Message: var m } && m.Contains("ticket", StringComparison.OrdinalIgnoreCase)).ShouldBeFalse();
    }

    [Fact]
    public void BuildTreeStepUpPayload_OperationArguments_AreOrderIndependent_AndValueAndPresenceSensitive()
    {
        var ab = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("a", "1"), ("b", "2")));
        var ba = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("b", "2"), ("a", "1")));
        var otherValue = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("a", "1"), ("b", "3")));
        var extra = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("a", "1"), ("b", "2"), ("c", "3")));
        var none = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs());
        var nullValue = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("a", null)));
        var emptyValue = GovernedTreeQueryService.BuildTreeStepUpPayload(TreeWithArgs(("a", "")));

        ba.ShouldBe(ab);
        otherValue.ShouldNotBe(ab);
        extra.ShouldNotBe(ab);
        none.ShouldNotBe(ab);
        nullValue.ShouldNotBe(emptyValue);
    }

    [Fact]
    public void BuildTreeStepUpPayload_ChildOperationArguments_ChangePayload()
    {
        TreeQueryNode Root(string value) => new(Table, ["id"])
        {
            Relations =
            [
                new TreeRelationNode("child", ["id"], ["parent_id"], true,
                    new TreeQueryNode(new TableIdentifier("pg", "hr", "kids"), ["id"])
                    {
                        OperationArguments = new Dictionary<string, object?> { ["k"] = value }
                    })
            ]
        };

        GovernedTreeQueryService.BuildTreeStepUpPayload(Root("x")).ShouldNotBe(GovernedTreeQueryService.BuildTreeStepUpPayload(Root("y")));
    }
}
