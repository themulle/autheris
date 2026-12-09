namespace Autheris.Tests.Unit.OData;

using System.Xml.Linq;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.OData;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1765: OData documents name a data product by its short name, so no <c>$metadata</c>, service document or flat entity set name
/// carries a tenant hash, and another tenant's product is never a candidate.
/// </summary>
public sealed class ODataProductShortNameTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
        PrimaryKeyColumns = ["id"]
    };

    [Fact]
    [Trait("Category", "Security")]
    public void ProductEntitySet_IsNamedByTheShortName_WithoutTenantHash()
    {
        var product = ProductSource.ObjectOf(TenantA, "sales", "orders_daily");
        var hash = SemanticVirtualTables.TenantSchema(TenantA);

        var names = ODataEntityNames.For([Table(product)]);

        names.NameOf(product).ShouldBe("products_sales_orders_daily");
        names.TryResolve("products_sales_orders_daily", out var resolved).ShouldBeTrue();
        resolved.ShouldBe(product);
        ODataEntityNames.BaseName(product).ShouldNotContain(hash);

        var csdl = ODataCsdlGenerator.GenerateMetadataXml([Table(product)]);
        csdl.ShouldNotContain(hash);
        XDocument.Parse(csdl).ToString().ShouldContain("products_sales_orders_daily");
    }

    [Fact]
    public void PhysicalTable_KeepsTheThreePartName()
    {
        ODataEntityNames.BaseName(new TableIdentifier("sales", "dbo", "orders")).ShouldBe("sales_dbo_orders");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ForeignProduct_IsDetected_OwnProductAndPhysicalTablesAreNot()
    {
        var own = ProductSource.ObjectOf(TenantA, "sales", "orders_daily");
        var foreign = ProductSource.ObjectOf(TenantB, "sales", "orders_daily");

        ODataHandler.IsForeignProduct(foreign, TenantA).ShouldBeTrue();
        ODataHandler.IsForeignProduct(own, TenantA).ShouldBeFalse();
        ODataHandler.IsForeignProduct(new TableIdentifier("products", "public", "orders"), TenantA).ShouldBeFalse();
        ODataHandler.IsForeignProduct(new TableIdentifier("sales", SemanticVirtualTables.TenantSchema(TenantB), "orders"), TenantA).ShouldBeFalse();
    }
}
