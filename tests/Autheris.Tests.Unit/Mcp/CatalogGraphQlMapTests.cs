namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The MCP view of the catalog GraphQL schema: GraphQL names of a table and the tables a query document reads,
/// so the guardrail can run ABAC and four-eyes on every table of a query_graphql call.
/// </summary>
public sealed class CatalogGraphQlMapTests : IDisposable
{
    private static readonly TableIdentifier Customers = new("crm", "dbo", "customers");
    private static readonly TableIdentifier Orders = new("crm", "dbo", "orders");
    private static readonly TableIdentifier Files = new("lake", "raw", "files");

    private readonly CatalogGraphQlMap _map;

    public CatalogGraphQlMapTests()
    {
        var metadata = Substitute.For<ITableMetadataRepository>();
        metadata.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(
        [
            Table(Customers, [new TableColumn { ColumnName = "id", DataType = "bigint" }, new TableColumn { ColumnName = "name", DataType = "varchar" }]),
            Table(Orders, [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "customer_id", DataType = "bigint" }, new TableColumn { ColumnName = "amount", DataType = "decimal(10,2)" }]),
            Table(Files, [new TableColumn { ColumnName = "path", DataType = "varchar" }], DataSourceType.LakehouseIceberg)
        ]));

        var relations = Substitute.For<ITableRelationRepository>();
        var relation = new TableRelation
        {
            RelationName = "customer_orders",
            ParentTableIdentifier = Customers,
            ChildTableIdentifier = Orders,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"]
        };
        relations.GetRelationsForTableAsync(Customers, Arg.Any<CancellationToken>()).Returns([relation]);
        relations.GetRelationsForTableAsync(Orders, Arg.Any<CancellationToken>()).Returns([]);
        relations.GetRelationsForTableAsync(Files, Arg.Any<CancellationToken>()).Returns([]);

        _map = new CatalogGraphQlMap(metadata, relations);
    }

    private static TableMetadata Table(TableIdentifier id, IReadOnlyList<TableColumn> columns, DataSourceType type = DataSourceType.Sql, string sourceName = "") => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, IsActive = true, SourceType = "PostgreSql", SourceName = sourceName, DataSourceType = type },
        Columns = columns
    };

    [Fact]
    public async Task GetTable_ReturnsTheGeneratedNames_AndGraphQlTypes()
    {
        var orders = await _map.GetTableAsync(Orders);

        orders.ShouldNotBeNull();
        orders.QueryField.ShouldBe("crm_dbo_orders");
        orders.FilterType.ShouldBe("crm_dbo_orders_filter");
        orders.OrderByType.ShouldBe("crm_dbo_orders_order_by");
        orders.Columns.Select(c => (c.ColumnName, c.GraphQlType)).ShouldBe([("id", "Int"), ("customer_id", "Long"), ("amount", "Decimal")]);
        orders.Relations.ShouldHaveSingleItem().Target.ShouldBe(Customers);
    }

    private static TableMetadata KeyedTable(string name, IReadOnlyList<string> primaryKey, params TableIndexDefinition[] indexes)
    {
        var meta = Table(new TableIdentifier("crm", "dbo", name), [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "email", DataType = "varchar" }]);
        return meta with { PrimaryKeyColumns = primaryKey, Indexes = indexes };
    }

    private static CatalogGraphQlMap MapOver(params TableMetadata[] tables) =>
        new(new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(tables), new Autheris.Tests.Common.Fakes.InMemoryTableRelationRepository());

    [Fact]
    public async Task GetTable_ListsAggregateAndConnectionSignatures()
    {
        var orders = (await _map.GetTableAsync(Orders))!;

        orders.ListArguments!.Select(a => (a.Name, a.Type)).ShouldBe(
            [("where", "crm_dbo_orders_filter"), ("orderBy", "[crm_dbo_orders_order_by!]"), ("first", "Int"), ("offset", "Int")]);
        orders.Aggregate!.Field.ShouldBe("crm_dbo_orders_aggregate");
        orders.Aggregate.ResultType.ShouldBe("crm_dbo_orders_aggregate_result");
        orders.Aggregate.Arguments.Select(a => a.Name).ShouldBe(["groupBy", "timeBuckets", "aggregates", "where", "orderBy", "limit"]);
        orders.Aggregate.Arguments.Single(a => a.Name == "aggregates").Type.ShouldBe("[crm_dbo_orders_aggregate_input!]!");
        orders.Connection!.Field.ShouldBe("crm_dbo_ordersConnection");
        orders.Connection.ResultType.ShouldBe("crm_dbo_ordersConnection");
        orders.Connection.Arguments.Select(a => (a.Name, a.Type)).ShouldBe(
            [("first", "Int"), ("after", "String"), ("where", "crm_dbo_orders_filter"), ("orderBy", "[crm_dbo_orders_order_by!]")]);
    }

    [Fact]
    public async Task GetTable_KeysetColumns_PrimaryKeyElseFirstUniqueIndexElseEmpty()
    {
        var map = MapOver(
            KeyedTable("pk", ["id"]),
            KeyedTable("uq", [], new TableIndexDefinition("ix_email", ["email"], true, null)),
            KeyedTable("none", []));

        (await map.GetTableAsync(new TableIdentifier("crm", "dbo", "pk")))!.KeysetColumns.ShouldBe(["id"]);
        (await map.GetTableAsync(new TableIdentifier("crm", "dbo", "uq")))!.KeysetColumns.ShouldBe(["email"]);
        (await map.GetTableAsync(new TableIdentifier("crm", "dbo", "none")))!.KeysetColumns.ShouldBeEmpty();
    }

    [Fact]
    public async Task CatalogGraphQlMap_RelationColumns_OwnSideFirst_BothDirections()
    {
        // Issue #392: the join keys are exposed with the owning table's columns first in both directions.
        var forward = (await _map.GetTableAsync(Customers))!.Relations.ShouldHaveSingleItem();
        forward.Columns.ShouldBe(["id"]);
        forward.TargetColumns.ShouldBe(["customer_id"]);

        var reverse = (await _map.GetTableAsync(Orders))!.Relations.ShouldHaveSingleItem();
        reverse.Columns.ShouldBe(["customer_id"]);
        reverse.TargetColumns.ShouldBe(["id"]);
    }

    [Fact]
    public async Task RealMap_FkHolderIsOutgoing_ReferencedTableIsIncoming()
    {
        var customers = await _map.GetTableAsync(Customers);
        var orders = await _map.GetTableAsync(Orders);
        var rows = new[] { Customers, Orders }.ToDictionary(
            static id => id,
            id => new CatalogVisibleRow(
                new TableMetadata
                {
                    Identifier = id,
                    Table = new Table { TableName = id.TableName, SchemaName = id.Schema, IsActive = true, SourceName = "" },
                    Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "customer_id", DataType = "int" }]
                },
                CatalogOutputShape.Full));
        IReadOnlySet<string> own = new HashSet<string>(["id", "customer_id"], StringComparer.OrdinalIgnoreCase);

        var fromOrders = CatalogDiscoveryService.ResolveJoinRelations(Orders, orders!.Relations, null, own, rows, 3).ShouldHaveSingleItem();
        var fromCustomers = CatalogDiscoveryService.ResolveJoinRelations(Customers, customers!.Relations, null, own, rows, 3).ShouldHaveSingleItem();

        (fromOrders.FromColumn, fromOrders.ToTable, fromOrders.ToColumn, fromOrders.Incoming).ShouldBe(("customer_id", Customers, "id", false));
        (fromCustomers.FromColumn, fromCustomers.ToTable, fromCustomers.ToColumn, fromCustomers.Incoming).ShouldBe(("id", Orders, "customer_id", true));
    }

    [Fact]
    public async Task GetTable_CrossSourceRelation_IsNotListedAndNamesNoOmittedTarget()
    {
        // BUG #75 (S-9): the MCP view is derived from the same model, so an omitted relation never shows up.
        var metadata = Substitute.For<ITableMetadataRepository>();
        metadata.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(
        [
            Table(Customers, [new TableColumn { ColumnName = "id", DataType = "bigint" }], sourceName: "pg1"),
            Table(Orders, [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "customer_id", DataType = "bigint" }], sourceName: "pg2")
        ]));
        var relations = Substitute.For<ITableRelationRepository>();
        relations.GetRelationsForTableAsync(Customers, Arg.Any<CancellationToken>()).Returns([new TableRelation
        {
            RelationName = "customer_orders",
            ParentTableIdentifier = Customers,
            ChildTableIdentifier = Orders,
            Cardinality = RelationCardinality.OneToMany,
            JoinKeysParent = ["id"],
            JoinKeysChild = ["customer_id"]
        }]);
        relations.GetRelationsForTableAsync(Orders, Arg.Any<CancellationToken>()).Returns([]);
        using var map = new CatalogGraphQlMap(metadata, relations);

        var customers = await map.GetTableAsync(Customers);
        var orders = await map.GetTableAsync(Orders);

        customers.ShouldNotBeNull().Relations.ShouldBeEmpty();
        orders.ShouldNotBeNull().Relations.ShouldBeEmpty();
    }

    [Fact]
    public async Task GetTable_TableOutsideTheGraphQlSchema_IsNull()
    {
        (await _map.GetTableAsync(Files)).ShouldBeNull();
    }

    [Fact]
    public async Task RootField_ResolvesBothWays_ForSanitizedNameWithUnderscores()
    {
        // Issue #682 A: the root field is a lossy, sanitized derivation of the id; only the model knows the mapping.
        var gps = new TableIdentifier("fleet-ops", "raw_v2", "gps_position");
        var metadata = Substitute.For<ITableMetadataRepository>();
        metadata.StubAllTables(Task.FromResult<IReadOnlyList<TableMetadata>>(
            [Table(gps, [new TableColumn { ColumnName = "id", DataType = "int" }])]));
        using var map = new CatalogGraphQlMap(metadata, Substitute.For<ITableRelationRepository>());

        (await map.GetRootFieldAsync(gps)).ShouldBe("fleet_ops_raw_v2_gps_position");
        (await map.GetRootFieldAsync(new TableIdentifier("FLEET-OPS", "RAW_V2", "GPS_POSITION"))).ShouldBe("fleet_ops_raw_v2_gps_position");
        (await map.ResolveRootFieldAsync("fleet_ops_raw_v2_gps_position", default)).ShouldBe(gps);
    }

    [Fact]
    public async Task RootField_UnknownCaseMismatchedOrOutsideTheSchema_IsNull()
    {
        (await _map.GetRootFieldAsync(Files)).ShouldBeNull();
        (await _map.ResolveRootFieldAsync("crm_dbo_unknown", default)).ShouldBeNull();
        (await _map.ResolveRootFieldAsync("CRM_DBO_ORDERS", default)).ShouldBeNull();
        (await _map.ResolveRootFieldAsync("crm_dbo_orders", default)).ShouldBe(Orders);
    }

    [Fact]
    public async Task ResolveDocument_CollectsRootTablesAndNestedRelations_ThroughFragments()
    {
        var customers = (await _map.GetTableAsync(Customers))!;
        var relationField = customers.Relations.Single().Field;

        var tables = await _map.ResolveDocumentTablesAsync($$"""
            query Q { c: crm_dbo_customers(first: 5) { id ...F __typename } }
            fragment F on crm_dbo_customers { {{relationField}} { amount } }
            """, default);

        tables.ShouldNotBeNull();
        tables.ShouldBe([Customers, Orders], ignoreOrder: true);
    }

    [Fact]
    public async Task ResolveDocument_IntrospectionOnly_ReadsNoTable()
    {
        var tables = await _map.ResolveDocumentTablesAsync("{ __schema { types { name } } __typename }", default);

        tables.ShouldNotBeNull();
        tables.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("not graphql {")]
    [InlineData("mutation { crm_dbo_customers { id } }")]
    [InlineData("subscription { crm_dbo_customers { id } }")]
    [InlineData("query A { crm_dbo_customers { id } } query B { crm_dbo_orders { id } }")]
    [InlineData("{ unknownField { id } }")]
    [InlineData("{ crm_dbo_customers { ...Missing } }")]
    public async Task ResolveDocument_AnythingElse_FailsClosed(string document)
    {
        (await _map.ResolveDocumentTablesAsync(document, default)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FragmentBomb25Levels_CompletesUnder1s_ReturnsDistinctTables()
    {
        // MCP-11: every level spreads the next one twice; without memoisation this is 2^25 expansions. The chain stays below MaxSelectionDepth (32), which counts fragment nesting.
        var customers = (await _map.GetTableAsync(Customers))!;
        var relationField = customers.Relations.Single().Field;
        var fragments = string.Join("\n", Enumerable.Range(0, 25).Select(i => $"fragment F{i} on crm_dbo_customers {{ ...F{i + 1} ...F{i + 1} }}"));
        var document = $"query Q {{ crm_dbo_customers {{ ...F0 }} }}\n{fragments}\nfragment F25 on crm_dbo_customers {{ id {relationField} {{ amount }} }}";

        // Deterministic seam: the walk counts every visited selection and fails closed (null) above MaxVisitedSelections (10_000).
        // Unmemoised, 2^25 = 33,554,432 expansions exceed that cap by a factor of ~3,300, so the NotBeNull assertion below only
        // holds with memoisation. The 30 s hang guard is a last resort and not the assertion.
        var tables = await _map.ResolveDocumentTablesAsync(document, default).WaitAsync(WaitHelper.HangGuard);

        tables.ShouldNotBeNull();
        tables.ShouldBe([Customers, Orders], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CyclicFragments_ReturnsNull()
    {
        (await _map.ResolveDocumentTablesAsync(
            "query Q { crm_dbo_customers { ...A } } fragment A on crm_dbo_customers { ...B } fragment B on crm_dbo_customers { ...A }", default))
            .ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task VisitedSelectionsCapExceeded_ReturnsNull_GuardrailDenies()
    {
        // MCP-11: more than 10,000 visited selections cannot be resolved, so the guardrail has no table list and denies.
        var fields = string.Join(" ", Enumerable.Repeat("id", 12_000));

        (await _map.ResolveDocumentTablesAsync($"{{ crm_dbo_customers {{ {fields} }} }}", default)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DocumentLongerThan64KB_ReturnsNull()
    {
        var padding = new string(' ', 70 * 1024);

        (await _map.ResolveDocumentTablesAsync($"{{ crm_dbo_customers {{ id }} }}{padding}", default)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GroupsRootField_ResolvesTable_DoesNotWalkRowAsEntity()
    {
        // The flat <table>_groups root maps to its table through the shared suffix helper; its row type is not the entity type, so the
        // selection below it is never walked as entity columns or relations. An unknown table stays unresolvable (fail closed).
        var tables = await _map.ResolveDocumentTablesAsync("{ g: crm_dbo_orders_groups(limit: 5) { id count total: amount_sum customer_orders } }", default);

        tables.ShouldBe([Orders]);
        (await _map.ResolveDocumentTablesAsync("{ crm_dbo_unknown_groups { count } }", default)).ShouldBeNull();
        (await _map.ResolveDocumentTablesAsync("{ crm_dbo_orders_aggregate_x { count } }", default)).ShouldBeNull();
    }

    public void Dispose() => _map.Dispose();
}
