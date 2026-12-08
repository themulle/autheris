namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Shouldly;
using Xunit;
using static ODataExtensionTestSupport;

/// <summary>
/// Issue #1596: <c>$apply</c> runs only through the governed aggregation (minimum group size, masking, privacy and cost rules of REST
/// analytics); unsupported transformations are 501 and options OData evaluates on the aggregated set are refused.
/// </summary>
[Trait("Category", "Security")]
public sealed class ODataApplyTests
{
    private static AggregationResult Groups(bool suppressed = false, params AggregationGroupRow[] groups) =>
        new(Orders, groups, null, new AggregationMetadata(5, SmallGroupStrategy.Suppress, suppressed, suppressed ? 1 : 0, 0, false, false));

    private static AggregationGroupRow Group(string region, long total) =>
        new(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["region"] = region }, 7,
            new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["Total"] = total });

    private static Task<ODataQueryResult> ApplyAsync(
        RecordingAggregationService? aggregation, string apply, string? filter = null, string? select = null, int? skip = null,
        bool includeCount = false, string? orderBy = null, int? top = null, string? expand = null)
    {
        var execution = Execution((table, _) => throw new InvalidOperationException("$apply must not read entity rows."));
        return Handler(execution, [OrdersTable()], aggregation: aggregation).ExecuteEntitySetQueryAsync(
            Caller(), Root, Orders, top, skip, select, includeCount, headers: null, orderBy, filter,
            new ODataQueryExtensions(Apply: apply, Expand: expand));
    }

    [Fact]
    public async Task Groupby_with_aggregate_runs_through_the_governed_aggregation()
    {
        var aggregation = new RecordingAggregationService(_ => Groups(false, Group("EU", 10), Group("US", 20)));

        var result = await ApplyAsync(aggregation, "filter(amount gt 5)/groupby((region),aggregate(amount with sum as Total))", orderBy: "Total desc", top: 10);

        result.StatusCode.ShouldBe(200);
        var query = aggregation.Queries.ShouldHaveSingleItem();
        query.Table.ShouldBe(Orders);
        query.GroupBy.ShouldBe(["region"]);
        var aggregate = query.Aggregates.ShouldNotBeNull().ShouldHaveSingleItem();
        (aggregate.Function, aggregate.Column, aggregate.Alias).ShouldBe((AggregateFunction.Sum, "amount", "Total"));
        query.Where.ShouldNotBeNull().ReferencedColumns.ShouldContain("amount");
        query.OrderBy.ShouldNotBeNull().ShouldHaveSingleItem().Column.ShouldBe("Total");
        query.Limit.ShouldBe(10);
        query.BypassTableConsent.ShouldBeFalse();
        query.MinGroupSizeOverride.ShouldBeNull();
        query.PreEvaluatedDecision.ShouldBeNull();

        Payload(result)["@odata.context"].ShouldBe("https://gw/odata/v4/$metadata#sales_dbo_orders(region,Total)");
        var rows = Value(result);
        rows.Count.ShouldBe(2);
        rows[0]["region"].ShouldBe("EU");
        rows[0]["Total"].ShouldBe(10L);
        rows[0].Keys.ShouldBe(["region", "Total"]);
    }

    [Fact]
    public async Task Count_and_distinct_count_map_to_the_governed_functions()
    {
        var aggregation = new RecordingAggregationService(_ => Groups());

        await ApplyAsync(aggregation, "aggregate($count as N,customer_id with countdistinct as Buyers)");

        var query = aggregation.Queries.ShouldHaveSingleItem();
        query.GroupBy.ShouldNotBeNull().ShouldBeEmpty();
        query.Aggregates.ShouldNotBeNull().Select(a => (a.Function, a.Column, a.Alias))
            .ShouldBe([(AggregateFunction.Count, (string?)null, "N"), (AggregateFunction.CountDistinct, "customer_id", "Buyers")]);
    }

    [Fact]
    public async Task Masked_column_is_refused_with_the_analytics_code_and_fixed_text()
    {
        var aggregation = new RecordingAggregationService(_ => throw new MaskedAggregationException("amount"));

        var result = await ApplyAsync(aggregation, "aggregate(amount with sum as Total)");

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe(MaskedAggregationException.ErrorCodeConst);
        ErrorMessage(result).ShouldNotContain("amount");
    }

    [Fact]
    public async Task Unavailable_column_answers_like_an_unknown_one()
    {
        var aggregation = new RecordingAggregationService(_ => throw new AggregationColumnUnavailableException());

        var result = await ApplyAsync(aggregation, "groupby((secret_col))");

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe(AggregationColumnUnavailableException.ErrorCodeConst);
        ErrorMessage(result).ShouldBe(AggregationColumnUnavailableException.FixedMessage);
    }

    [Fact]
    public async Task Suppressed_small_groups_are_signalled_without_counts()
    {
        var aggregation = new RecordingAggregationService(_ => Groups(true, Group("EU", 10)));

        var result = await ApplyAsync(aggregation, "groupby((region),aggregate(amount with sum as Total))");

        result.StatusCode.ShouldBe(200);
        result.GroupsSuppressed.ShouldBeTrue();
        Value(result).ShouldHaveSingleItem();
        System.Text.Json.JsonSerializer.Serialize(result.Payload).ShouldNotContain("Suppressed");
    }

    [Theory]
    [InlineData("compute(amount mul 2 as Double)")]
    [InlineData("topcount(3,amount)")]
    [InlineData("groupby((customer/region))")]
    [InlineData("aggregate(amount with custom as X)")]
    [InlineData("groupby((region))/filter(Total gt 1)")]
    [InlineData("filter(amount gt 1)/filter(amount lt 9)/aggregate($count as N)")]
    public async Task Unsupported_transformation_is_501_and_never_ignored(string apply)
    {
        var aggregation = new RecordingAggregationService(_ => Groups());

        var result = await ApplyAsync(aggregation, apply);

        result.StatusCode.ShouldBe(501);
        aggregation.Queries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("groupby(region)")]
    [InlineData("aggregate(amount with sum)")]
    [InlineData("groupby((region),aggregate(amount with sum as region))")]
    [InlineData("groupby((re;gion))")]
    [InlineData("aggregate(amount with sum as T")]
    public async Task Malformed_apply_is_400(string apply)
    {
        var aggregation = new RecordingAggregationService(_ => Groups());

        var result = await ApplyAsync(aggregation, apply);

        result.StatusCode.ShouldBe(400);
        aggregation.Queries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("filter")]
    [InlineData("select")]
    [InlineData("skip")]
    [InlineData("count")]
    [InlineData("expand")]
    public async Task Options_of_the_aggregated_set_are_refused(string option)
    {
        var aggregation = new RecordingAggregationService(_ => Groups());

        var result = await ApplyAsync(
            aggregation,
            "groupby((region))",
            filter: option == "filter" ? "region eq 'EU'" : null,
            select: option == "select" ? "region" : null,
            skip: option == "skip" ? 1 : null,
            includeCount: option == "count",
            expand: option == "expand" ? "customer" : null);

        result.StatusCode.ShouldBe(400);
        aggregation.Queries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Without_the_aggregation_service_apply_is_501()
    {
        var result = await ApplyAsync(null, "groupby((region))");

        result.StatusCode.ShouldBe(501);
    }

    [Fact]
    public async Task Invalid_aggregate_argument_is_400_without_the_service_text()
    {
        var aggregation = new RecordingAggregationService(_ => throw new ArgumentException("Aggregate function 'Sum' requires a numeric column, but 'region' has type 'varchar'."));

        var result = await ApplyAsync(aggregation, "aggregate(region with sum as S)");

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldNotContain("region");
    }

    [Fact]
    public async Task Top_zero_still_runs_the_governed_aggregation_and_its_refusals()
    {
        var refused = new RecordingAggregationService(_ => throw new MaskedAggregationException("amount"));
        var allowed = new RecordingAggregationService(_ => Groups(true, Group("EU", 10)));

        var refusedResult = await ApplyAsync(refused, "groupby((region),aggregate(amount with sum as Total))", top: 0);
        var allowedResult = await ApplyAsync(allowed, "groupby((region),aggregate(amount with sum as Total))", top: 0);

        refusedResult.StatusCode.ShouldBe(403);
        refused.Queries.ShouldHaveSingleItem();
        allowedResult.StatusCode.ShouldBe(200);
        allowed.Queries.ShouldHaveSingleItem().Limit.ShouldBe(1);
        Value(allowedResult).ShouldBeEmpty();
        allowedResult.GroupsSuppressed.ShouldBeFalse();
    }
}
