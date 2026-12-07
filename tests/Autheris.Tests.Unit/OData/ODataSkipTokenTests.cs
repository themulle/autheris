namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;
using static ODataExtensionTestSupport;

/// <summary>
/// Issue #1596: <c>$skiptoken</c> continues the declared key order with a signed cursor bound to caller, tenant, entity set, key, directions
/// and request shape; every token that is not honoured fails closed with one fixed answer and no row.
/// </summary>
[Trait("Category", "Security")]
public sealed class ODataSkipTokenTests
{
    private static StubGatewayExecutionService PagedCustomers(int rows = 3, params (string Column, ColumnAccessLevel Level)[] access) =>
        Execution((table, _) => new TableQueryPage(Rows(rows), Clear(table, access), TotalCount: 42));

    private static async Task<string> IssueTokenAsync(string? filter = null, string? select = null, string sid = "S-1-5-21-ANALYST", TableIdentifier? table = null)
    {
        var id = table ?? Customers;
        var handler = Handler(PagedCustomers(), [CustomersTable(), Table(Orders, ["id", "name"])], Encoder());
        var result = await handler.ExecuteEntitySetQueryAsync(
            Caller(sid), Root, id, top: 2, skip: null, select: select, includeCount: false, headers: null, orderBy: null, filter: filter);
        result.StatusCode.ShouldBe(200);
        return SkipTokenOf(NextLink(result)).ShouldNotBeNull();
    }

    private static Task<ODataQueryResult> FollowAsync(
        StubGatewayExecutionService execution, string token, string sid = "S-1-5-21-ANALYST", string tenant = "sales",
        string? filter = null, string? select = null, int? skip = null, string? orderBy = null, TableIdentifier? table = null) =>
        Handler(execution, [CustomersTable(), Table(Orders, ["id", "name"])], Encoder()).ExecuteEntitySetQueryAsync(
            Caller(sid, tenant), Root, table ?? Customers, top: 2, skip: skip, select: select, includeCount: false, headers: null,
            orderBy: orderBy, filter: filter, new ODataQueryExtensions(SkipToken: token));

    [Fact]
    public async Task Default_order_page_of_a_keyed_table_links_with_a_skiptoken_instead_of_an_offset()
    {
        var result = await Handler(PagedCustomers(), [CustomersTable()], Encoder()).ExecuteEntitySetQueryAsync(
            Caller(), Root, Customers, top: 2, skip: null, select: null, includeCount: false, headers: null);

        var link = NextLink(result).ShouldNotBeNull();
        link.ShouldStartWith("https://gw/odata/v4/sales/dbo/customers?$skiptoken=");
        link.ShouldNotContain("$skip=");
        link.ShouldContain("$top=2");
    }

    [Fact]
    public async Task Following_the_token_seeks_past_the_last_row_with_a_parameter()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers(rows: 1);

        var result = await FollowAsync(execution, token);

        result.StatusCode.ShouldBe(200);
        var request = execution.LastPageRequest.ShouldNotBeNull();
        request.After.ShouldBe(0);
        request.Filter.ShouldNotBeNull().SqlPredicate.ShouldContain("> @cursor_0");
        request.Filter.Parameters["@cursor_0"].ShouldBe(2);
        NextLink(result).ShouldBeNull();
    }

    [Fact]
    public async Task Tampered_token_fails_closed_without_reading()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token[..^2] + (token[^1] == 'A' ? "BB" : "AA"));

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldBe(ODataHandler.InvalidSkipTokenMessage);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Forged_token_fails_closed_without_reading()
    {
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, "v2|deadbeef|1700000000|eyJpZCI6MX0.c2lnbmF0dXJl");

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldBe(ODataHandler.InvalidSkipTokenMessage);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Token_of_another_caller_fails_closed()
    {
        var token = await IssueTokenAsync(sid: "S-1-5-21-OTHER");
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token);

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Token_presented_under_another_tenant_fails_closed()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token, tenant: "finance");

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Theory]
    [InlineData("region eq 'EU'", null)]
    [InlineData(null, "id,name")]
    public async Task Token_does_not_verify_for_another_filter_or_projection(string? filter, string? select)
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token, filter: filter, select: select);

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Token_of_another_entity_set_fails_closed()
    {
        var token = await IssueTokenAsync(table: Orders);
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token, table: Customers);

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Theory]
    [InlineData(5, null)]
    [InlineData(null, "name desc")]
    public async Task Token_combined_with_skip_or_orderby_is_refused(int? skip, string? orderBy)
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers();

        var result = await FollowAsync(execution, token, skip: skip, orderBy: orderBy);

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Masked_key_issues_no_token_and_keeps_the_offset_link()
    {
        var result = await Handler(PagedCustomers(3, ("id", ColumnAccessLevel.Mask)), [CustomersTable()], Encoder()).ExecuteEntitySetQueryAsync(
            Caller(), Root, Customers, top: 2, skip: null, select: null, includeCount: false, headers: null);

        var link = NextLink(result).ShouldNotBeNull();
        link.ShouldContain("$skip=2");
        link.ShouldNotContain("$skiptoken");
    }

    [Fact]
    public async Task Valid_token_whose_key_became_masked_returns_no_rows()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers(3, ("id", ColumnAccessLevel.Mask));

        var result = await FollowAsync(execution, token);

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldBe(ODataHandler.InvalidSkipTokenMessage);
        System.Text.Json.JsonSerializer.Serialize(result.Payload).ShouldNotContain("n1");
    }

    [Fact]
    public async Task Explicit_orderby_keeps_the_offset_link()
    {
        var result = await Handler(PagedCustomers(), [CustomersTable()], Encoder()).ExecuteEntitySetQueryAsync(
            Caller(), Root, Customers, top: 2, skip: null, select: null, includeCount: false, headers: null, orderBy: "name");

        NextLink(result).ShouldNotBeNull().ShouldContain("$skip=2");
    }

    [Fact]
    public async Task Without_a_codec_every_token_is_refused()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers();

        var result = await Handler(execution, [CustomersTable()]).ExecuteEntitySetQueryAsync(
            Caller(), Root, Customers, top: 2, skip: null, select: null, includeCount: false, headers: null, orderBy: null, filter: null,
            new ODataQueryExtensions(SkipToken: token));

        result.StatusCode.ShouldBe(400);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Count_of_a_token_page_is_the_total_without_the_seek()
    {
        var token = await IssueTokenAsync();
        var execution = PagedCustomers(rows: 1);

        var result = await Handler(execution, [CustomersTable()], Encoder()).ExecuteEntitySetQueryAsync(
            Caller(), Root, Customers, top: 2, skip: null, select: null, includeCount: true, headers: null, orderBy: null, filter: null,
            new ODataQueryExtensions(SkipToken: token));

        result.StatusCode.ShouldBe(200);
        Payload(result)["@odata.count"].ShouldBe(42L);
        execution.PageCalls.Count.ShouldBe(2);
        execution.PageCalls[0].Request.IncludeTotalCount.ShouldBeFalse();
        execution.PageCalls[1].Request.Filter.ShouldBeNull();
        execution.PageCalls[1].Request.IncludeTotalCount.ShouldBeTrue();
    }
}
