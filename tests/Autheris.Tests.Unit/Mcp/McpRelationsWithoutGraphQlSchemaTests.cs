namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common.Fakes;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1902: <c>describe_dataset</c> (compact <c>relations</c>) lists the declared relations from the stored relations, so a
/// partitioned or switched off GraphQL catalog schema (<c>SchemaPartitioning</c>) returns the same relations as the default mode.
/// The caller's visibility rules are unchanged: a relation towards a table the caller cannot see stays hidden.
/// </summary>
public sealed class McpRelationsWithoutGraphQlSchemaTests
{
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier Customers = new("sales", "public", "customers");
    private static readonly TableIdentifier Secrets = new("sales", "public", "secrets");
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static readonly McpSessionContext Session = new("s1", "agent", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-USER");

    private readonly ICatalogDiscoveryService _discovery = Substitute.For<ICatalogDiscoveryService>();

    public McpRelationsWithoutGraphQlSchemaTests()
    {
        Visible(Orders, "id", "customer_id", "secret_id");
        Visible(Customers, "id", "name");
        Visible(Secrets, "id");
    }

    private static TableMetadata Table(TableIdentifier id, params string[] columns) => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, IsActive = true, SourceType = "PostgreSql", SourceName = "sales", DataSourceType = DataSourceType.Sql },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "int" }).ToList()
    };

    private static TableRelation Relation(string name, TableIdentifier parent, TableIdentifier child, string childKey) => new()
    {
        Id = Guid.NewGuid(),
        RelationName = name,
        ParentTableIdentifier = parent,
        ChildTableIdentifier = child,
        Cardinality = RelationCardinality.OneToMany,
        JoinKeysParent = ["id"],
        JoinKeysChild = [childKey]
    };

    private static CatalogGraphQlMap Map(GraphQlSchemaPartitioningMode mode)
    {
        var tables = new InMemoryTableMetadataRepository(
            Table(Orders, "id", "customer_id", "secret_id"),
            Table(Customers, "id", "name"),
            Table(Secrets, "id"));
        var relations = new InMemoryTableRelationRepository(
            Relation("customer_orders", Customers, Orders, "customer_id"),
            Relation("secret_orders", Secrets, Orders, "secret_id"));
        var module = new CatalogGraphQlTypeModule(tables, relations, graphQlOptions: new GraphQLOptions
        {
            SchemaPartitioning = mode,
            PartitionAllowedDomains = ["crm"] // the sales tables are outside a domain partition
        });
        return new CatalogGraphQlMap(tables, relations, typeModule: module);
    }

    private void Visible(TableIdentifier id, params string[] columns) =>
        _discovery.GetDatasetDetailAsync(id, Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<CatalogDatasetDetail?>(new CatalogDatasetDetail(
                DatasetId: id.ToString(),
                Domain: id.Domain,
                Schema: id.Schema,
                Table: id.TableName,
                Columns: columns.Select(c => new CatalogColumnDetail(c, "int", "Public", "Clear", IsPrimaryKey: false, IsPiiIndicator: false)).ToList(),
                PrimaryKeys: [],
                Sensitivity: "INTERNAL",
                IsActive: true)));

    private async Task<McpTableSchemaResult> DescribeCompactAsync(GraphQlSchemaPartitioningMode mode)
    {
        using var map = Map(mode);
        var handler = new McpToolExecutionHandler(
            Substitute.For<IGovernedSqlExecutionService>(),
            Substitute.For<IGovernedDataQueryService>(),
            _discovery,
            Substitute.For<IApiDispatcherService>(),
            Substitute.For<ILineageGraphStore>(),
            Substitute.For<ITableMetadataRepository>(),
            graphQlMap: map);
        var tool = new McpToolDefinition(McpDatasetTools.DescribeDataset, "Describe", "{}", TargetGraphQLOperation: McpDatasetTools.DescribeDataset);
        var json = await handler.ExecuteToolAsync(
            tool,
            """{"format":"compact","datasets":["sales.public.orders","sales.public.customers","sales.public.secrets"]}""",
            Session);
        return JsonSerializer.Deserialize<McpTableSchemaResult>(json, JsonOpts)!;
    }

    private static Dictionary<string, IReadOnlyList<McpTableRelation>> RelationsByTable(McpTableSchemaResult result) =>
        result.Tables.ToDictionary(t => t.Dataset, t => t.Relations);

    [Theory]
    [InlineData(GraphQlSchemaPartitioningMode.NoCatalogTables)]
    [InlineData(GraphQlSchemaPartitioningMode.ByPermissionTier)]
    public async Task DescribeCompact_PartitionedSchema_SameRelationsAsDefaultMode(GraphQlSchemaPartitioningMode mode)
    {
        var expected = RelationsByTable(await DescribeCompactAsync(GraphQlSchemaPartitioningMode.None));
        var actual = RelationsByTable(await DescribeCompactAsync(mode));

        expected[Orders.ToString()].Select(r => r.TargetTable).ShouldBe(["sales.public.customers", "sales.public.secrets"], ignoreOrder: true);
        actual.Keys.ShouldBe(expected.Keys, ignoreOrder: true);
        foreach (var (dataset, relations) in expected)
        {
            actual[dataset].ShouldBe(relations, $"relations of {dataset}");
        }
    }

    [Fact]
    public async Task DescribeCompact_NoCatalogTables_NamesNoGraphQlField()
    {
        var result = await DescribeCompactAsync(GraphQlSchemaPartitioningMode.NoCatalogTables);

        result.Tables.ShouldAllBe(t => t.GraphQlField == null);
        result.Tables.Single(t => t.Dataset == Orders.ToString()).Relations.ShouldContain(new McpTableRelation("sales.public.customers", "customer_id", "id"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DescribeCompact_NoCatalogTables_RelationToInvisibleTarget_IsOmitted()
    {
        _discovery.GetDatasetDetailAsync(Secrets, Arg.Any<RequestContext>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<CatalogDatasetDetail?>(null));

        var result = await DescribeCompactAsync(GraphQlSchemaPartitioningMode.NoCatalogTables);

        var orders = result.Tables.Single(t => t.Dataset == Orders.ToString());
        orders.Relations.ShouldBe([new McpTableRelation("sales.public.customers", "customer_id", "id")]);
        result.Tables.ShouldAllBe(t => t.Relations.All(r => r.TargetTable != "sales.public.secrets"));
    }
}
