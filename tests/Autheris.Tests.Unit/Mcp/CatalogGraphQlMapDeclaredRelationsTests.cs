namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common.Fakes;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1902: the declared relations of a table come from the stored relations, independent of which tables the GraphQL
/// schema contains. With <c>SchemaPartitioning</c> (or the catalog schema switched off) the relations are those of the default
/// mode; only GraphQL field names the live schema does not have are absent.
/// </summary>
public sealed class CatalogGraphQlMapDeclaredRelationsTests
{
    private static readonly TableIdentifier Customers = new("crm", "dbo", "customers");
    private static readonly TableIdentifier Orders = new("crm", "dbo", "orders");
    private static readonly TableIdentifier Regions = new("geo", "dbo", "regions");
    private static readonly TableIdentifier Archived = new("crm", "dbo", "archived");
    private static readonly TableIdentifier HiddenTarget = new("crm", "dbo", "vault");

    private static TableMetadata Table(TableIdentifier id, bool hidden = false, bool active = true, params string[] columns) => new()
    {
        Identifier = id,
        Table = new Table { TableName = id.TableName, SchemaName = id.Schema, IsActive = active, SourceType = "PostgreSql", SourceName = "crm", DataSourceType = DataSourceType.Sql, DiscoveryHidden = hidden },
        Columns = columns.Select(c => new TableColumn { ColumnName = c, DataType = "int" }).ToList()
    };

    private static TableRelation Relation(string name, TableIdentifier parent, TableIdentifier child, string parentKey, string childKey) => new()
    {
        Id = Guid.NewGuid(),
        RelationName = name,
        ParentTableIdentifier = parent,
        ChildTableIdentifier = child,
        Cardinality = RelationCardinality.OneToMany,
        JoinKeysParent = [parentKey],
        JoinKeysChild = [childKey]
    };

    private static CatalogGraphQlMap Map(GraphQlSchemaPartitioningMode mode, params string[] allowedDomains)
    {
        var tables = new InMemoryTableMetadataRepository(
            Table(Customers, columns: ["id", "region_id"]),
            Table(Orders, columns: ["id", "customer_id", "vault_id"]),
            Table(Regions, columns: ["id"]),
            Table(Archived, active: false, columns: ["id", "order_id"]),
            Table(HiddenTarget, hidden: true, columns: ["id"]));
        var relations = new InMemoryTableRelationRepository(
            Relation("customer_orders", Customers, Orders, "id", "customer_id"),
            Relation("region_customers", Regions, Customers, "id", "region_id"),
            Relation("order_archive", Orders, Archived, "id", "order_id"),
            Relation("vault_orders", HiddenTarget, Orders, "id", "vault_id"));
        var options = new GraphQLOptions { SchemaPartitioning = mode, PartitionAllowedDomains = [.. allowedDomains] };
        var module = new CatalogGraphQlTypeModule(tables, relations, graphQlOptions: options);
        return new CatalogGraphQlMap(tables, relations, typeModule: module);
    }

    private static IEnumerable<(TableIdentifier Target, bool IsList, string Columns, string TargetColumns)> Payload(IReadOnlyList<GraphQlRelationMapping>? relations) =>
        (relations ?? []).Select(r => (r.Target, r.IsList, string.Join(',', r.Columns ?? []), string.Join(',', r.TargetColumns ?? [])));

    [Fact]
    public async Task DefaultMode_DeclaredRelations_AreTheSchemaRelations()
    {
        using var map = Map(GraphQlSchemaPartitioningMode.None);

        var schema = (await map.GetTableAsync(Customers))!.Relations;
        var declared = await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(Customers);

        declared.ShouldBeSameAs(schema);
        declared!.Count.ShouldBe(2);
        declared.ShouldAllBe(r => r.Field != null);
    }

    [Fact]
    public async Task NoCatalogTables_DeclaredRelations_SameAsDefaultMode_WithoutGraphQlFields()
    {
        using var reference = Map(GraphQlSchemaPartitioningMode.None);
        using var map = Map(GraphQlSchemaPartitioningMode.NoCatalogTables);

        (await map.GetTableAsync(Customers)).ShouldBeNull("the switched off schema has no catalog table");
        foreach (var table in new[] { Customers, Orders, Regions })
        {
            var expected = await ((IDeclaredRelationMap)reference).GetDeclaredRelationsAsync(table);
            var actual = await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(table);

            expected.ShouldNotBeNull();
            expected.ShouldNotBeEmpty();
            Payload(actual).ShouldBe(Payload(expected));
            actual!.ShouldAllBe(r => r.Field == null);
        }
    }

    [Fact]
    public async Task DomainPartition_TableOutsideThePartition_KeepsItsRelations_InsideKeepsItsFields()
    {
        using var reference = Map(GraphQlSchemaPartitioningMode.None);
        using var map = Map(GraphQlSchemaPartitioningMode.ByPermissionTier, "crm");

        (await map.GetTableAsync(Regions)).ShouldBeNull("geo is outside the partition");
        Payload(await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(Regions))
            .ShouldBe(Payload(await ((IDeclaredRelationMap)reference).GetDeclaredRelationsAsync(Regions)));

        var expected = (await ((IDeclaredRelationMap)reference).GetDeclaredRelationsAsync(Customers))!;
        var actual = (await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(Customers))!;
        Payload(actual).ShouldBe(Payload(expected));
        actual.Single(r => r.Target == Orders).Field.ShouldBe(expected.Single(r => r.Target == Orders).Field, "the live schema has this field");
        actual.Single(r => r.Target == Regions).Field.ShouldBeNull("the live schema has no field towards a table outside the partition");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeclaredRelations_Unpartitioned_KeepsDiscoveryHiddenTargetsOut()
    {
        using var map = Map(GraphQlSchemaPartitioningMode.NoCatalogTables);

        var orders = await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(Orders);

        Payload(orders).Select(r => r.Target).ShouldBe([Customers]);
        (await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(HiddenTarget)).ShouldBeNull("a discovery-hidden table has no entry");
        (await ((IDeclaredRelationMap)map).GetDeclaredRelationsAsync(Archived)).ShouldBeNull("an inactive table has no entry");
    }
}
