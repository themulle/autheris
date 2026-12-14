using System;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>Issue #1096: only an active, non-hidden table (or semantic virtual table) is an eligible grant or request target.</summary>
[Trait("Category", "Security")]
public sealed class CatalogTargetEligibilityTests
{
    [Fact]
    public void CatalogTargetEligibility_Enforces_Active_And_NonHidden_Boundary()
    {
        var physical = PhysicalTable("orders");
        var physicalHidden = PhysicalTable("orders_hidden", discoveryHidden: true);
        var physicalInactive = PhysicalTable("orders_off", isActive: false);
        var virtualTable = VirtualTable("own_m");

        CatalogTargetEligibility.IsEligibleTarget(null).ShouldBeFalse();
        CatalogTargetEligibility.IsEligibleTarget(physical).ShouldBeTrue();
        CatalogTargetEligibility.IsEligibleTarget(virtualTable).ShouldBeTrue();
        CatalogTargetEligibility.IsEligibleTarget(physicalHidden).ShouldBeFalse();
        CatalogTargetEligibility.IsEligibleTarget(physicalHidden, allowDiscoveryHidden: true).ShouldBeTrue();
        CatalogTargetEligibility.IsEligibleTarget(physicalInactive).ShouldBeFalse();
        CatalogTargetEligibility.IsEligibleTarget(physicalInactive, allowDiscoveryHidden: true).ShouldBeFalse();
    }

    private static TableMetadata PhysicalTable(string name, bool isActive = true, bool discoveryHidden = false) => new()
    {
        Identifier = new TableIdentifier("sales", "dbo", name),
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = "sales",
            SchemaName = "dbo",
            TableName = name,
            IsActive = isActive,
            DiscoveryHidden = discoveryHidden,
            DataSourceType = DataSourceType.Sql
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };

    private static TableMetadata VirtualTable(string name)
    {
        var id = SemanticVirtualTables.IdentifierFor(name);
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = name,
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
        };
    }
}
