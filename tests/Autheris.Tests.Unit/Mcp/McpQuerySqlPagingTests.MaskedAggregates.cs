namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

public sealed partial class McpQuerySqlPagingTests
{
    private const string MaskedReport = "SELECT id, name, COALESCE(MAX(email), @fallback) AS email FROM sales.public.orders GROUP BY id, name ORDER BY id";

    private static string OptionArgs(string sql, object? option = null, string? next = null, object? parameters = null, object? view = null)
    {
        var map = new Dictionary<string, object?> { ["sql"] = sql };
        if (option is not null) map["maskedAggregates"] = option;
        if (next is not null) map["next"] = next;
        if (parameters is not null) map["parameters"] = parameters;
        if (view is not null) map["view"] = view;
        return JsonSerializer.Serialize(map);
    }

    [Fact]
    public async Task QuerySql_MaskedAggregates_ReturnsTypedNull_AndASuppliedParameterOfTheReplacedItemIsNotBound()
    {
        var bound = new List<IReadOnlyList<object?>>();
        var (handler, _, executedSql) = CreatePipeline(maxResultRows: 5, maskEmail: true, boundValues: bound);
        var parameters = new { fallback = "fallback-value" };

        (await MappedCodeAsync(handler, OptionArgs(MaskedReport, parameters: parameters))).ShouldBe("AGGREGATION_ON_MASKED_COLUMN");
        executedSql.ShouldBeEmpty();

        var json = await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(MaskedReport, "null", parameters: parameters), CreateSession());

        ErrorCode(json).ShouldBeNull();
        var sql = executedSql.ShouldHaveSingleItem();
        sql.ShouldContain("CAST(NULL AS ");
        sql.ShouldNotContain("MAX(", Case.Insensitive);
        Flatten(bound).ShouldNotContain("fallback-value");
    }

    [Fact]
    public async Task QuerySql_MaskedAggregates_AClearColumnKeepsItsValuesAndTheParameterIsBound()
    {
        var bound = new List<IReadOnlyList<object?>>();
        var (handler, _, executedSql) = CreatePipeline(maxResultRows: 5, boundValues: bound);

        const string sql = "SELECT id, COALESCE(MAX(name), @fallback) AS name FROM sales.public.orders GROUP BY id ORDER BY id";
        await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, "null", parameters: new { fallback = "fallback-value" }), CreateSession());

        executedSql.ShouldHaveSingleItem().ShouldContain("MAX(", Case.Insensitive);
        Flatten(bound).ShouldContain("fallback-value");
    }

    public static TheoryData<object> InvalidOptionValues() => new() { "NULL", "refuse", "", true, 0, new[] { "null" }, new { mode = "null" } };

    [Theory]
    [MemberData(nameof(InvalidOptionValues))]
    public async Task QuerySqlAndAnalyzeQuery_AnotherOptionValue_IsInvalidParams(object value)
    {
        var (handler, _, executedSql) = CreatePipeline();
        var analyze = McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.AnalyzeQuery);

        ErrorCode(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(ParamSql, value), CreateSession())).ShouldBe("INVALID_PARAMS");
        ErrorCode(await handler.ExecuteToolAsync(analyze, OptionArgs(ParamSql, value), CreateSession())).ShouldBe("INVALID_PARAMS");

        executedSql.ShouldBeEmpty();
    }

    [Fact]
    public async Task QuerySql_JsonNullOption_IsTheDefault_AndCallRefusesTheOption()
    {
        var capture = new List<CapturingSqlService>();
        var (handler, _, _) = CreatePipeline(capture: capture);

        ErrorCode(await handler.ExecuteToolAsync(QuerySqlTool, """{"sql":"SELECT id, name FROM sales.public.orders","maskedAggregates":null}""", CreateSession())).ShouldBeNull();
        capture.Single().Requests.ShouldHaveSingleItem().MaskedAggregates.ShouldBe(MaskedAggregateMode.Refuse);

        var call = await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs("CALL some_procedure()", "null"), CreateSession());
        ErrorCode(call).ShouldBe("INVALID_PARAMS");
        call.ShouldContain("CALL");
        capture.Single().Requests.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("null", MaskedAggregateMode.Null)]
    [InlineData(null, MaskedAggregateMode.Refuse)]
    public async Task QuerySql_CountPageAndFallback_AllCarryTheOption(string? option, MaskedAggregateMode expected)
    {
        var capture = new List<CapturingSqlService>();
        var (handler, _, _) = CreatePipeline(maxResultRows: 5, capture: capture);
        capture.Single().ThrowPagingUnsupportedOnce = true;
        capture.Single().RewriteResult = result => result.OriginalSql.Contains("COUNT(", StringComparison.OrdinalIgnoreCase)
            ? result with { Rows = [new Dictionary<string, object?> { ["n"] = 5L }], RowCount = 1 }
            : result;

        await TryRunAsync(handler, OptionArgs("SELECT id, name FROM sales.public.orders", option, view: new { totalCount = true }));

        var requests = capture.Single().Requests;
        requests.ShouldNotBeEmpty();
        requests.ShouldAllBe(r => r.MaskedAggregates == expected);

        requests.Clear();
        capture.Single().ThrowPagingUnsupportedOnce = true;
        await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs("SELECT id, name FROM sales.public.orders", option), CreateSession());
        requests.Count.ShouldBe(2);   // the page, then the unpaged fallback
        requests.ShouldAllBe(r => r.MaskedAggregates == expected);
    }

    [Fact]
    public async Task QuerySql_PageToken_BelongsToTheOption()
    {
        var (handler, _, _) = CreatePipeline(maxResultRows: 2, maskEmail: true);
        const string sql = "SELECT id, name FROM sales.public.orders ORDER BY id";

        var with = NextOf(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, "null"), CreateSession())).ShouldNotBeNull();
        var without = NextOf(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql), CreateSession())).ShouldNotBeNull();

        AssertPagingTokenInvalid(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, next: with), CreateSession()));
        AssertPagingTokenInvalid(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, "null", without), CreateSession()));
        ErrorCode(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, "null", with), CreateSession())).ShouldBeNull();
        ErrorCode(await handler.ExecuteToolAsync(QuerySqlTool, OptionArgs(sql, next: without), CreateSession())).ShouldBeNull();
    }
}
