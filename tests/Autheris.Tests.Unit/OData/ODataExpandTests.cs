namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;
using static ODataExtensionTestSupport;

/// <summary>
/// Issue #1596: single-level <c>$expand</c> follows only declared relations to tables the caller can see, reads the related rows through the
/// governed page read of the target, needs clear join keys on both sides and never cuts the related set silently.
/// </summary>
[Trait("Category", "Security")]
public sealed class ODataExpandTests
{
    private static TableRelation Relation(string name, TableIdentifier child, RelationCardinality cardinality = RelationCardinality.OneToMany) => new()
    {
        ParentTableIdentifier = Customers,
        ChildTableIdentifier = child,
        RelationName = name,
        JoinKeysParent = ["id"],
        JoinKeysChild = ["customer_id"],
        Cardinality = cardinality
    };

    private static readonly InMemoryTableRelationRepository Relations = new(
        Relation("orders", Orders),
        Relation("secrets", Secrets));

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> CustomerRows() =>
        [Row(("id", 1), ("name", "a")), Row(("id", 2), ("name", "b"))];

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> OrderRows() =>
        [Row(("id", 10), ("customer_id", 1), ("amount", 5)), Row(("id", 11), ("customer_id", 1), ("amount", 7))];

    private static StubGatewayExecutionService Execution(
        Func<TableIdentifier, TablePageRequest, TableQueryPage>? child = null,
        params (string Column, ColumnAccessLevel Level)[] parentAccess) =>
        ODataExtensionTestSupport.Execution((table, request) => table == Customers
            ? new TableQueryPage(CustomerRows(), Clear(table, parentAccess), null)
            : child?.Invoke(table, request) ?? new TableQueryPage(OrderRows(), Clear(table), OrderRows().Count));

    private static Task<ODataQueryResult> ExpandAsync(
        StubGatewayExecutionService execution, string expand, Func<TableMetadata, TableAccessDecision>? policy = null, string? select = null,
        ITableRelationRepository? relations = null) =>
        Handler(execution, [CustomersTable(), OrdersTable(), SecretsTable()], relations: relations ?? Relations, policy: policy)
            .ExecuteEntitySetQueryAsync(Caller(), Root, Customers, top: 5, skip: null, select: select, includeCount: false, headers: null,
                orderBy: null, filter: null, new ODataQueryExtensions(Expand: expand));

    private static TableAccessDecision DenySecrets(TableMetadata meta) =>
        meta.Identifier == Secrets ? TableAccessDecision.Denied(meta.Identifier, "denied") : Clear(meta.Identifier);

    [Fact]
    public async Task One_to_many_relation_inlines_the_governed_child_rows_per_parent()
    {
        var execution = Execution();

        var result = await ExpandAsync(execution, "orders");

        result.StatusCode.ShouldBe(200);
        var rows = Value(result);
        ((IEnumerable<IReadOnlyDictionary<string, object?>>)rows[0]["orders"]!).Count().ShouldBe(2);
        ((IEnumerable<IReadOnlyDictionary<string, object?>>)rows[1]["orders"]!).ShouldBeEmpty();

        var childCall = execution.PageCalls.Single(c => c.Table == Orders);
        childCall.Request.RequestedFields.ShouldBeNull();
        var filter = childCall.Request.Filter.ShouldNotBeNull();
        filter.SqlPredicate.ShouldBe("\"customer_id\" IN (@od_exp_0, @od_exp_1)");
        filter.Parameters.Values.ShouldBe([1, 2], ignoreOrder: true);
    }

    [Fact]
    public async Task Many_to_one_relation_inlines_an_object_or_null()
    {
        var relations = new InMemoryTableRelationRepository(Relation("first_order", Orders, RelationCardinality.ManyToOne));

        var result = await ExpandAsync(Execution(), "first_order", relations: relations);

        var rows = Value(result);
        rows[0]["first_order"].ShouldBeAssignableTo<IReadOnlyDictionary<string, object?>>()!["id"].ShouldBe(10);
        rows[1]["first_order"].ShouldBeNull();
    }

    [Fact]
    public async Task Invisible_target_answers_exactly_like_an_unknown_navigation_property()
    {
        var invisible = Execution();
        var hidden = await ExpandAsync(invisible, "secrets", DenySecrets);
        var unknown = await ExpandAsync(Execution(), "secrets", relations: new InMemoryTableRelationRepository(Relation("orders", Orders)));

        hidden.StatusCode.ShouldBe(400);
        JsonSerializer.Serialize(hidden.Payload).ShouldBe(JsonSerializer.Serialize(unknown.Payload));
        invisible.PageCalls.ShouldNotContain(c => c.Table == Secrets);
        invisible.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Denied_child_read_fails_closed_without_rows()
    {
        var execution = Execution((table, _) => new TableQueryPage(OrderRows(), TableAccessDecision.Denied(table, "consent"), null));

        var result = await ExpandAsync(execution, "orders");

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldContain("not available");
        JsonSerializer.Serialize(result.Payload).ShouldNotContain("amount");
    }

    [Fact]
    public async Task Masked_parent_join_key_is_refused()
    {
        var result = await ExpandAsync(Execution(null, ("id", ColumnAccessLevel.Mask)), "orders");

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("RELATION_KEY_MASKED");
    }

    [Fact]
    public async Task Masked_child_join_key_is_refused_before_the_child_is_read()
    {
        var execution = Execution();

        var result = await ExpandAsync(execution, "orders", meta => meta.Identifier == Orders
            ? Clear(meta.Identifier, ("customer_id", ColumnAccessLevel.Mask))
            : Clear(meta.Identifier));

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("RELATION_KEY_MASKED");
        execution.PageCalls.ShouldNotContain(c => c.Table == Orders);
    }

    [Fact]
    public async Task Related_set_above_the_limit_is_refused_not_cut()
    {
        var execution = Execution((table, _) => new TableQueryPage(OrderRows(), Clear(table), TotalCount: ODataHandler.MaxExpandedRows + 1L));

        var result = await ExpandAsync(execution, "orders");

        result.StatusCode.ShouldBe(400);
        ErrorMessage(result).ShouldBe(ODataHandler.ExpandTooLargeMessage);
    }

    [Fact]
    public async Task Capped_related_read_is_refused_not_cut()
    {
        var execution = Execution((table, _) => new TableQueryPage(OrderRows(), Clear(table), TotalCount: 3));

        var result = await ExpandAsync(execution, "orders");

        result.StatusCode.ShouldBe(400);
    }

    [Fact]
    public async Task Related_read_without_a_count_is_501()
    {
        var execution = Execution((table, _) => new TableQueryPage(OrderRows(), Clear(table), TotalCount: null));

        var result = await ExpandAsync(execution, "orders");

        result.StatusCode.ShouldBe(501);
    }

    [Theory]
    [InlineData("orders($select=id)")]
    [InlineData("orders/items")]
    [InlineData("*")]
    [InlineData("orders/$ref")]
    public async Task Nested_options_multi_level_and_wildcard_are_501(string expand)
    {
        var execution = Execution();

        var result = await ExpandAsync(execution, expand);

        result.StatusCode.ShouldBe(501);
        execution.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task Join_key_left_out_of_select_is_read_for_the_join_and_removed()
    {
        var execution = Execution();

        var result = await ExpandAsync(execution, "orders", select: "name");

        result.StatusCode.ShouldBe(200);
        execution.PageCalls.First(c => c.Table == Customers).Request.RequestedFields.ShouldBe(["name", "id"]);
        Value(result)[0].Keys.ShouldBe(["name", "orders"], ignoreOrder: true);
    }

    [Fact]
    public async Task Relation_named_like_a_column_is_not_a_navigation_property()
    {
        var relations = new InMemoryTableRelationRepository(Relation("name", Orders));

        var result = await ExpandAsync(Execution(), "name", relations: relations);

        result.StatusCode.ShouldBe(400);
    }

    [Fact]
    public async Task Next_link_keeps_the_expand_option()
    {
        var execution = ODataExtensionTestSupport.Execution((table, _) => table == Customers
            ? new TableQueryPage(Rows(7), Clear(table), null)
            : new TableQueryPage([], Clear(table), 0));

        var result = await ExpandAsync(execution, "orders");

        NextLink(result).ShouldNotBeNull().ShouldContain("$expand=orders");
    }

    [Fact]
    public async Task Hidden_parent_answers_like_a_denied_read_for_known_and_unknown_navigation_names()
    {
        static TableAccessDecision DenyCustomers(TableMetadata meta) =>
            meta.Identifier == Customers ? TableAccessDecision.Denied(meta.Identifier, "denied") : Clear(meta.Identifier);
        var deniedRead = ODataExtensionTestSupport.Execution((table, _) => new TableQueryPage([], TableAccessDecision.Denied(table, "denied"), null));
        var plain = await Handler(deniedRead, [CustomersTable(), OrdersTable(), SecretsTable()], relations: Relations, policy: DenyCustomers)
            .ExecuteEntitySetQueryAsync(Caller(), Root, Customers, top: 5, skip: null, select: null, includeCount: false, headers: null,
                orderBy: null, filter: null);

        var known = await ExpandAsync(Execution(), "orders", DenyCustomers);
        var unknown = await ExpandAsync(Execution(), "no_such_relation", DenyCustomers);

        known.StatusCode.ShouldBe(403);
        JsonSerializer.Serialize(known.Payload).ShouldBe(JsonSerializer.Serialize(plain.Payload));
        JsonSerializer.Serialize(unknown.Payload).ShouldBe(JsonSerializer.Serialize(plain.Payload));
    }

    [Fact]
    public async Task Join_value_predicate_does_not_satisfy_a_required_filter_of_the_target()
    {
        var execution = Execution();

        await ExpandAsync(execution, "orders");

        var filter = execution.PageCalls.Single(c => c.Table == Orders).Request.Filter.ShouldNotBeNull();
        filter.ConstrainedColumns.ShouldNotBeNull().ShouldBeEmpty();
    }
}
