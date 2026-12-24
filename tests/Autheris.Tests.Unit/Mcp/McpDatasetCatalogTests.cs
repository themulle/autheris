#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Mcp;

using Autheris.Tests.Unit.TestSupport;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// MCP dataset tools: list_datasets, describe_dataset and sample_rows show only what the caller may see
/// and read rows only through the governed table path.
/// </summary>
public sealed class McpDatasetCatalogTests
{
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier Payroll = new("hr", "public", "payroll");

    private readonly ITableMetadataRepository _metadata = Substitute.For<ITableMetadataRepository>();
    private readonly IConsentRepository _consents = Substitute.For<IConsentRepository>();
    private readonly IGatewayExecutionService _gateway = Substitute.For<IGatewayExecutionService>();
    private readonly IGoldenQueryService _golden = Substitute.For<IGoldenQueryService>();

    public McpDatasetCatalogTests()
    {
        _metadata.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([Table(Orders, "Customer orders"), Table(Payroll, "Salaries")]));
        _golden.GetGoldenQueriesAsync(Arg.Any<GoldenQueryReadContext>(), Arg.Any<string?>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IReadOnlyList<GoldenQuery>>([]));
        // The caller has an Allow consent on orders that grants id and amount, but not customer_email.
        _consents.GetAllActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(
            [
                new Consent
                {
                    TableIdentifier = Orders,
                    Effect = ConsentEffect.Allow,
                    GranteeSid = new Sid("S-1-USER"),
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                    ValidTo = DateTimeOffset.UtcNow.AddDays(1),
                    ColumnRules =
                    [
                        new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear }
                    ]
                }
            ]));
    }

    private static TableMetadata Table(TableIdentifier id, string description) => new()
    { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("customer_email"),
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, Description = description },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int", Description = "Key" },
            new TableColumn { ColumnName = "amount", DataType = "decimal", Description = "Order amount" },
            new TableColumn { ColumnName = "customer_email", DataType = "varchar", Description = "Contact" }
        ]
    };

    private static ClaimsPrincipal User(params string[] roles) =>
        new(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-USER"),
                .. roles.Select(r => new Claim(ClaimTypes.Role, r))
            ],
            "MCP"));

    private readonly IGraphQlCatalogMap _graphQl = Substitute.For<IGraphQlCatalogMap>();

    private McpDatasetCatalog Catalog(GatewayOptions? options = null) =>
        new(_metadata, _consents, _gateway, _golden, Options.Create(options ?? new GatewayOptions()), _graphQl,
            visibilityService: Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.Create(_metadata.ServeSingleReadsFromCatalog(), _consents, options ?? new GatewayOptions()),
            switches: ReadPathSwitches.From(options ?? new GatewayOptions()));

    private void MapOrdersToGraphQl() =>
        _graphQl.GetTableAsync(Orders, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            Orders, "sales_public_orders", "sales_public_orders", "sales_public_orders_filter", "sales_public_orders_order_by",
            [
                new GraphQlColumnMapping("id", "id", "Int"),
                new GraphQlColumnMapping("amount", "amount", "Decimal"),
                new GraphQlColumnMapping("customer_email", "customer_email", "String")
            ],
            [new GraphQlRelationMapping("payroll_by_order", Payroll, IsList: false)]));

    [Fact]
    public async Task ListDatasets_PointsToGraphQlFirst_AndListsTheEnabledProtocols()
    {
        MapOrdersToGraphQl();
        var options = new GatewayOptions { Mcp = new McpOptions { Enabled = true }, WebSql = new WebSqlOptions { Enabled = true }, DuckDbOlap = new DuckDbOlapOptions { Enabled = false } };

        var result = await Catalog(options).ListDatasetsAsync(User(), null, null);

        result.Datasets.ShouldHaveSingleItem().GraphQlField.ShouldBe("sales_public_orders");
        result.Guidance!.ShouldContain("query_graphql");
        var endpoints = result.Endpoints!;
        endpoints[0].Protocol.ShouldBe("GraphQL");
        endpoints[0].Url.ShouldBe("/graphql");
        endpoints[0].Preferred.ShouldBeTrue();
        endpoints.Count(e => e.Preferred).ShouldBe(1);
        endpoints.Select(e => e.Protocol).ShouldContain("OData v4");
        endpoints.Select(e => e.Protocol).ShouldContain("WebSQL");
        endpoints.Select(e => e.Protocol).ShouldNotContain("DuckDB OLAP");
    }

    [Fact]
    public async Task DescribeDataset_ExplainsTheGraphQlQuery_ForVisibleColumnsAndDatasetsOnly()
    {
        MapOrdersToGraphQl();

        var result = await Catalog().DescribeDatasetAsync(User(), "sales.public.orders");

        var graphQl = result.GraphQl.ShouldNotBeNull();
        graphQl.Endpoint.ShouldBe("/graphql");
        graphQl.QueryField.ShouldBe("sales_public_orders");
        graphQl.FilterType.ShouldBe("sales_public_orders_filter");
        var exampleQuery = graphQl.ExampleQuery.ShouldNotBeNull();
        exampleQuery.ShouldContain("sales_public_orders(first: 10)");
        exampleQuery.ShouldContain("id amount");
        exampleQuery.ShouldNotContain("customer_email");
        graphQl.Arguments!.ShouldContain("where");
        // The related payroll table is hidden from this caller, so its relation is not offered.
        graphQl.Relations.ShouldBeEmpty();
        result.Columns[1].GraphQlField.ShouldBe("amount");
        result.Columns[1].GraphQlType.ShouldBe("Decimal");
        result.OtherAccess!.ShouldContain(a => a.Protocol == "OData v4" && a.Url == "/odata/v4/sales/public/orders");
        result.OtherAccess!.ShouldNotContain(a => a.Preferred);
    }

    [Fact]
    public async Task DescribeDataset_Admin_SeesRelationsToOtherDatasets()
    {
        MapOrdersToGraphQl();

        var result = await Catalog().DescribeDatasetAsync(User("GovernanceAdmin"), "sales.public.orders");

        result.GraphQl!.Relations.ShouldHaveSingleItem().ShouldBe(new McpGraphQlRelation("payroll_by_order", "hr.public.payroll", false));
    }

    private void MapOrdersRelation(string[] own, string[] target) =>
        _graphQl.GetTableAsync(Orders, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            Orders, "sales_public_orders", "sales_public_orders", "sales_public_orders_filter", "sales_public_orders_order_by",
            [new GraphQlColumnMapping("id", "id", "Int"), new GraphQlColumnMapping("amount", "amount", "Decimal")],
            [new GraphQlRelationMapping("payroll_by_order", Payroll, IsList: false, own, target)]));

    private static readonly McpGraphQlArgument[] OrdersListArgs =
        [new("where", "sales_public_orders_filter"), new("orderBy", "[sales_public_orders_order_by!]"), new("first", "Int"), new("offset", "Int")];

    private void MapOrdersWithSignatures(string[] own, string[] target, params string[] keys) =>
        _graphQl.GetTableAsync(Orders, Arg.Any<CancellationToken>()).Returns(new GraphQlTableMapping(
            Orders, "sales_public_orders", "sales_public_orders", "sales_public_orders_filter", "sales_public_orders_order_by",
            [new GraphQlColumnMapping("id", "id", "Int"), new GraphQlColumnMapping("amount", "amount", "Decimal")],
            [new GraphQlRelationMapping("payroll_by_order", Payroll, IsList: false, own, target)],
            OrdersListArgs,
            new GraphQlRootFieldSignature("sales_public_orders_aggregate", "sales_public_orders_aggregate_result", [new("aggregates", "[sales_public_orders_aggregate_input!]!")]),
            new GraphQlRootFieldSignature("sales_public_ordersConnection", "sales_public_ordersConnection", [new("first", "Int"), new("after", "String")]),
            keys));

    private static McpDescribeNarrowing.Request Narrow(object? include = null, object? columns = null, int? offset = null, int? limit = null)
    {
        McpDescribeNarrowing.TryParse(include, columns, offset, limit, null, out var request).ShouldBeTrue();
        return request;
    }

    private Task<McpDatasetDescription> DescribeAsync(McpDatasetCatalog catalog, ClaimsPrincipal user, string dataset, McpDescribeNarrowing.Request? narrowing) =>
        catalog.DescribeDatasetAsync(user, dataset, graphQlField: null, sqlName: null, language: null, brief: false, narrowing);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationsOnly_HiddenTargetStillOmitted()
    {
        MapOrdersRelation(["id"], ["salary_secret"]);

        var result = await DescribeAsync(Catalog(), User(), "sales.public.orders", Narrow("relations"));

        result.GraphQl!.Relations.ShouldBeEmpty();
        var json = System.Text.Json.JsonSerializer.Serialize(result);
        json.ShouldNotContain("salary_secret");
        json.ShouldNotContain("payroll");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationsOnly_EqualsRelationsOfFullBlock_ForAdmin()
    {
        MapOrdersRelation(["id"], ["id"]);
        var catalog = Catalog();
        var admin = User("GovernanceAdmin");

        var only = await DescribeAsync(catalog, admin, "sales.public.orders", Narrow("relations"));
        var full = await DescribeAsync(catalog, admin, "sales.public.orders", Narrow("graphql,relations"));

        System.Text.Json.JsonSerializer.Serialize(only.GraphQl!.Relations).ShouldBe(System.Text.Json.JsonSerializer.Serialize(full.GraphQl!.Relations));
        only.GraphQl.Relations.ShouldHaveSingleItem();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationsOnly_HiddenJoinColumn_PairsNull()
    {
        MapOrdersRelation(["id", "ghost"], ["id", "amount"]);

        var result = await DescribeAsync(Catalog(), User("GovernanceAdmin"), "sales.public.orders", Narrow("relations"));

        result.GraphQl!.Relations.ShouldHaveSingleItem().Columns.ShouldBeNull();
    }

    [Fact]
    public async Task Describe_RelationsOnly_NoOtherGraphQlMembers()
    {
        MapOrdersWithSignatures(["id"], ["id"], "id");

        var result = await DescribeAsync(Catalog(), User("GovernanceAdmin"), "sales.public.orders", Narrow("relations"));

        var json = System.Text.Json.JsonSerializer.Serialize(result, McpResultJson.Options);
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        doc.RootElement.GetProperty("graphQl").EnumerateObject().Select(p => p.Name).ShouldBe(["relations"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_GraphQlMapNull_RelationsOnly_NoGraphQlBlock()
    {
        var result = await DescribeAsync(Catalog(), User(), "sales.public.orders", Narrow("relations"));

        result.GraphQl.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_HiddenTable_AllIncludeCombinations_SameNotFound()
    {
        MapOrdersWithSignatures(["id"], ["id"], "id");
        var catalog = Catalog();

        async Task<string> Outcome(string dataset, McpDescribeNarrowing.Request? narrowing)
        {
            var ex = await Should.ThrowAsync<Exception>(() => DescribeAsync(catalog, User(), dataset, narrowing));
            return ex.GetType().FullName + "|" + ex.Message;
        }

        var baseline = await Outcome("hr.public.payroll", null);
        foreach (var include in new object?[] { "relations", "graphql", "columns", "graphql,relations" })
        {
            (await Outcome("hr.public.payroll", Narrow(include))).ShouldBe(baseline);
            (await Outcome("hr.public.missing", Narrow(include))).ShouldBe(baseline.Replace("payroll", "missing"));
        }
    }

    [Fact]
    public async Task DescribeDataset_GraphQlBlock_NamesAggregateConnectionAndVariables()
    {
        MapOrdersWithSignatures([], [], "id");

        var graphQl = (await Catalog().DescribeDatasetAsync(User(), "sales.public.orders")).GraphQl.ShouldNotBeNull();

        graphQl.Variables!.Select(v => (v.Name, v.Type)).ShouldBe(OrdersListArgs.Select(v => (v.Name, v.Type)));
        graphQl.Aggregate!.Field.ShouldBe("sales_public_orders_aggregate");
        graphQl.Aggregate.Variables.ShouldHaveSingleItem().Type.ShouldBe("[sales_public_orders_aggregate_input!]!");
        graphQl.Connection!.Available.ShouldBeTrue();
        graphQl.Connection.Field.ShouldBe("sales_public_ordersConnection");
        graphQl.Connection.KeyFields.ShouldBe(["id"]);
        graphQl.Connection.Reason.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DescribeDataset_ColumnPagingDoesNotChangeConnectionAvailability()
    {
        MapOrdersWithSignatures([], [], "id");
        var catalog = Catalog();

        var full = (await DescribeAsync(catalog, User(), "sales.public.orders", null)).GraphQl!.Connection;
        var paged = (await DescribeAsync(catalog, User(), "sales.public.orders", Narrow(offset: 1, limit: 1))).GraphQl!.Connection;
        var named = (await DescribeAsync(catalog, User(), "sales.public.orders", Narrow(columns: "amount"))).GraphQl!.Connection;

        var expected = System.Text.Json.JsonSerializer.Serialize(full, McpResultJson.Options);
        System.Text.Json.JsonSerializer.Serialize(paged, McpResultJson.Options).ShouldBe(expected);
        System.Text.Json.JsonSerializer.Serialize(named, McpResultJson.Options).ShouldBe(expected);
        full!.Available.ShouldBeTrue();
    }

    [Fact]
    public async Task DescribeDataset_NoKeyColumns_ConnectionUnavailable()
    {
        MapOrdersWithSignatures([], []);

        var connection = (await Catalog().DescribeDatasetAsync(User(), "sales.public.orders")).GraphQl!.Connection.ShouldNotBeNull();

        connection.Available.ShouldBeFalse();
        connection.Reason.ShouldBe("no_usable_key");
    }

    [Fact]
    public async Task Describe_RelationColumns_AllVisible_ListsPairsInOrder()
    {
        MapOrdersRelation(["id", "amount"], ["id", "amount"]);

        var result = await Catalog().DescribeDatasetAsync(User("GovernanceAdmin"), "sales.public.orders");

        result.GraphQl!.Relations.ShouldHaveSingleItem().Columns.ShouldBe([new McpRelationColumnPair("id", "id"), new McpRelationColumnPair("amount", "amount")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationColumns_OwnColumnHidden_AllPairsNull()
    {
        MapOrdersRelation(["id", "ghost"], ["id", "amount"]);

        var result = await Catalog().DescribeDatasetAsync(User("GovernanceAdmin"), "sales.public.orders");

        var relation = result.GraphQl!.Relations.ShouldHaveSingleItem();
        relation.Dataset.ShouldBe("hr.public.payroll");
        relation.Columns.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationColumns_TargetColumnHidden_AllPairsNull()
    {
        MapOrdersRelation(["id", "amount"], ["id", "salary"]);

        var result = await Catalog().DescribeDatasetAsync(User("GovernanceAdmin"), "sales.public.orders");

        result.GraphQl!.Relations.ShouldHaveSingleItem().Columns.ShouldBeNull();
    }

    private static GatewayOptions Bypass() => new() { Insecure = new InsecureGettingStartedOptions { danger_bypass_mcp_auth = true } };

    [Fact]
    public async Task Describe_RelationColumns_Bypass_ListsPairs()
    {
        MapOrdersRelation(["id", "amount"], ["id", "amount"]);

        var result = await Catalog(Bypass()).DescribeDatasetAsync(User(), "sales.public.orders");

        result.GraphQl!.Relations.ShouldHaveSingleItem().Columns.ShouldBe([new McpRelationColumnPair("id", "id"), new McpRelationColumnPair("amount", "amount")]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationColumns_Bypass_InactiveTarget_Null()
    {
        MapOrdersRelation(["id"], ["id"]);
        var catalog = Catalog(Bypass());
        var inactive = new TableMetadata
        {
            Identifier = Payroll,
            Table = new Table { TableName = "payroll", SchemaName = "public", Description = "Salaries", IsActive = false },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };
        _metadata.GetTableMetadataAsync(Payroll, Arg.Any<CancellationToken>()).Returns(inactive);

        var result = await catalog.DescribeDatasetAsync(User(), "sales.public.orders");

        result.GraphQl!.Relations.ShouldHaveSingleItem().Columns.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Describe_RelationToHiddenTarget_StillOmitted_NoColumnsLeak()
    {
        // I392-T-08: the caller cannot see payroll; neither the relation nor any column name of it is serialized.
        MapOrdersRelation(["id"], ["salary_secret"]);

        var result = await Catalog().DescribeDatasetAsync(User(), "sales.public.orders");

        result.GraphQl!.Relations.ShouldBeEmpty();
        var json = System.Text.Json.JsonSerializer.Serialize(result);
        json.ShouldNotContain("salary_secret");
        json.ShouldNotContain("payroll");
    }

    [Fact]
    public async Task DescribeDataset_OutsideTheGraphQlSchema_OffersTheOtherPaths()
    {
        var result = await Catalog().DescribeDatasetAsync(User(), "sales.public.orders");

        result.GraphQl.ShouldBeNull();
        result.OtherAccess!.ShouldContain(a => a.Protocol == "OData v4");
    }

    [Fact]
    public async Task ListDatasets_ShowsOnlyTablesWithAConsent()
    {
        var result = await Catalog().ListDatasetsAsync(User(), search: null, domain: null);

        result.Datasets.Select(d => d.Id).ShouldBe(["sales.public.orders"]);
        result.Datasets[0].Description.ShouldBe("Customer orders");
        result.Datasets[0].ColumnCount.ShouldBe(2);
        result.Total.ShouldBe(1);
        result.Truncated.ShouldBeFalse();
    }

    [Fact]
    public async Task ListDatasets_Admin_SeesTheWholeCatalog_AndSearchFilters()
    {
        var all = await Catalog().ListDatasetsAsync(User("GovernanceAdmin"), search: null, domain: null);
        all.Datasets.Select(d => d.Id).ShouldBe(["hr.public.payroll", "sales.public.orders"]);

        var bySearch = await Catalog().ListDatasetsAsync(User("GovernanceAdmin"), search: "salar", domain: null);
        bySearch.Datasets.Select(d => d.Id).ShouldBe(["hr.public.payroll"]);

        var byDomain = await Catalog().ListDatasetsAsync(User("GovernanceAdmin"), search: null, domain: "SALES");
        byDomain.Datasets.Select(d => d.Id).ShouldBe(["sales.public.orders"]);
    }

    [Fact]
    public async Task ListDatasets_AnonymousCaller_SeesNothing()
    {
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity([], "MCP"));

        var result = await Catalog().ListDatasetsAsync(anonymous, null, null);

        result.Datasets.ShouldBeEmpty();
    }

    [Fact]
    public async Task DescribeDataset_ReturnsOnlyGrantedColumns_AndExamples()
    {
        _golden.GetGoldenQueriesAsync(Arg.Any<GoldenQueryReadContext>(), "sales", "orders", Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IReadOnlyList<GoldenQuery>>(
                [new GoldenQuery("g1", "sales", "orders", "Big orders", "Orders above 1000", "query { orders { id } }", "{\"min\":1000}")]));

        var result = await Catalog().DescribeDatasetAsync(User(), "Sales.Public.Orders");

        result.Id.ShouldBe("sales.public.orders");
        result.Description.ShouldBe("Customer orders");
        result.Columns.Select(c => c.Name).ShouldBe(["id", "amount"]);
        result.Columns[0].PrimaryKey.ShouldBeTrue();
        result.Columns[1].Type.ShouldBe("decimal");
        result.Examples.ShouldHaveSingleItem().Title.ShouldBe("Big orders");
        result.Examples[0].Variables.ShouldBe("{\"min\":1000}");
    }

    [Fact]
    public async Task DescribeDataset_HiddenTable_LooksLikeAMissingTable()
    {
        var hidden = await Should.ThrowAsync<TableNotFoundException>(() => Catalog().DescribeDatasetAsync(User(), "hr.public.payroll"));
        var missing = await Should.ThrowAsync<TableNotFoundException>(() => Catalog().DescribeDatasetAsync(User(), "hr.public.nothing"));

        hidden.Message.ShouldBe(missing.Message.Replace("nothing", "payroll"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("sales.orders")]
    [InlineData("procedure-orders")]
    [InlineData("a.b.c.d")]
    public async Task DescribeDataset_RejectsIdsThatAreNotDomainSchemaTable(string dataset)
    {
        await Should.ThrowAsync<ArgumentException>(() => Catalog().DescribeDatasetAsync(User(), dataset));
    }

    [Fact]
    public async Task DescribeDataset_UnknownBareModelName_IsNotFound()
    {
        // #1762: one token names a semantic model of the governance domain; an unknown one is not found like any unknown dataset.
        await Should.ThrowAsync<TableNotFoundException>(() => Catalog().DescribeDatasetAsync(User(), "orders"));
    }

    [Fact]
    public async Task SampleRows_ReadsThroughTheGovernedTablePath_WithAClampedCount()
    {
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows =
        [
            new Dictionary<string, object?> { ["id"] = 1, ["amount"] = 10m }
        ];
        _gateway.ExecuteTableQueryAsync(Arg.Any<ClaimsPrincipal?>(), Orders, Arg.Any<int?>(), Arg.Any<int?>(),
                Arg.Any<IReadOnlyDictionary<string, object?>?>(), Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult((rows, TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>()))));

        var principal = User();
        var result = await Catalog().SampleRowsAsync(principal, "sales.public.orders", count: 500);

        result.Id.ShouldBe("sales.public.orders");
        result.RowCount.ShouldBe(1);
        result.Rows.ShouldBe(rows);
        await _gateway.Received(1).ExecuteTableQueryAsync(principal, Orders, 20, 0,
            Arg.Any<IReadOnlyDictionary<string, object?>?>(), Arg.Any<IReadOnlyList<string>?>(),
            Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task SampleRows_DeniedDecision_IsForbidden()
    {
        _gateway.ExecuteTableQueryAsync(Arg.Any<ClaimsPrincipal?>(), Orders, Arg.Any<int?>(), Arg.Any<int?>(),
                Arg.Any<IReadOnlyDictionary<string, object?>?>(), Arg.Any<IReadOnlyList<string>?>(),
                Arg.Any<IReadOnlyDictionary<string, string[]>?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(((IReadOnlyList<IReadOnlyDictionary<string, object?>>)[], TableAccessDecision.Denied(Orders, "no consent"))));

        await Should.ThrowAsync<GatewayForbiddenException>(() => Catalog().SampleRowsAsync(User(), "sales.public.orders", count: null));
    }

    [Fact]
    public async Task SampleRows_HiddenTable_NeverReachesTheDatabase()
    {
        await Should.ThrowAsync<TableNotFoundException>(() => Catalog().SampleRowsAsync(User(), "hr.public.payroll", count: 5));

        await _gateway.DidNotReceiveWithAnyArgs().ExecuteTableQueryAsync(default, default, default, default, default, default, default, default);
    }

    [Fact]
    public async Task ListDatasets_SupportsPaging_WithOffsetAndLimit()
    {
        var t1 = Table(new TableIdentifier("sales", "public", "t1"), "Table 1");
        var t2 = Table(new TableIdentifier("sales", "public", "t2"), "Table 2");
        var t3 = Table(new TableIdentifier("sales", "public", "t3"), "Table 3");

        _metadata.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>([t1, t2, t3]));

        var admin = User("GatewayAdmin");
        var resultPage1 = await Catalog().ListDatasetsAsync(admin, search: null, domain: null, offset: 0, limit: 2);

        resultPage1.Datasets.Count.ShouldBe(2);
        resultPage1.Total.ShouldBe(3);
        resultPage1.Truncated.ShouldBeTrue();
        resultPage1.Offset.ShouldBe(0);
        resultPage1.Limit.ShouldBe(2);
        resultPage1.NextOffset.ShouldBe(2);

        var resultPage2 = await Catalog().ListDatasetsAsync(admin, search: null, domain: null, offset: 2, limit: 2);
        resultPage2.Datasets.Count.ShouldBe(1);
        resultPage2.Total.ShouldBe(3);
        resultPage2.Truncated.ShouldBeFalse();
        resultPage2.Offset.ShouldBe(2);
        resultPage2.NextOffset.ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(GraphQlSchemaPartitioningMode.None, true)]
    [InlineData(GraphQlSchemaPartitioningMode.NoCatalogTables, false)]
    [InlineData(GraphQlSchemaPartitioningMode.ByConsentScope, false)]
    [InlineData(GraphQlSchemaPartitioningMode.ByPermissionTier, false)]
    public async Task DescribeDataset_ExampleNamingAColumnHiddenFromDiscovery_IsLeftOutWithOrWithoutGraphQlMapping(GraphQlSchemaPartitioningMode mode, bool mapped)
    {
        if (mapped)
        {
            MapOrdersToGraphQl();
        }

        var options = new GatewayOptions
        {
            GraphQL = new GraphQLOptions { SchemaPartitioning = mode },
            GoldenQueries = new GoldenQueryOptions
            {
                InitialQueries =
                [
                    new GoldenQueryDefinition("hidden-sql", "sales", "orders", "With email", "Contact list", "SELECT id, customer_email FROM sales.public.orders"),
                    new GoldenQueryDefinition("hidden-vars", "sales", "orders", "By email", "Filter", "SELECT id FROM sales.public.orders WHERE amount > :min", "{\"customer_email\":\"x\"}"),
                    new GoldenQueryDefinition("clear", "sales", "orders", "Amounts", "Plain", "SELECT id, amount FROM sales.public.orders")
                ]
            }
        };
        var demo = Substitute.For<IDemoDataSwitch>();
        demo.Enabled.Returns(false);
        var golden = new GoldenQueryService(Options.Create(options), Microsoft.Extensions.Logging.Abstractions.NullLogger<GoldenQueryService>.Instance, demo);
        var catalog = new McpDatasetCatalog(_metadata, _consents, _gateway, golden, Options.Create(options), _graphQl,
            visibilityService: Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.Create(_metadata.ServeSingleReadsFromCatalog(), _consents, options),
            switches: ReadPathSwitches.From(options));

        var result = await catalog.DescribeDatasetAsync(User(), "sales.public.orders");

        result.Columns.Select(c => c.Name).ShouldNotContain("customer_email");
        result.Examples.Select(e => e.Title).ShouldBe(["Amounts"]);
    }
}
