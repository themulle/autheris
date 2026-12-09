namespace Autheris.Tests.Unit.Mcp;

using System.Text.Json;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1762: MCP tool arguments that name a dataset by its short name are put into the catalog form of the session tenant before the
/// guardrail and the executor read them; the session tenant is the only source of the hash and every other argument stays unchanged.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpDatasetNameArgumentsTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");

    private static string? Dataset(string? json, string name = "dataset") =>
        json is null ? null : JsonDocument.Parse(json).RootElement.GetProperty(name).GetString();

    [Fact]
    public void Bare_model_name_resolves_to_the_session_tenant_model()
    {
        var args = """{"dataset":"orders_kpis","brief":true}""";

        Dataset(McpDatasetNameArguments.Expand(args, TenantA.Value)).ShouldBe(SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis").ToString());
        Dataset(McpDatasetNameArguments.Expand(args, TenantB.Value)).ShouldBe(SemanticVirtualTables.IdentifierFor(TenantB, "orders_kpis").ToString());
    }

    [Theory]
    [InlineData("dataset")]
    [InlineData("sqlName")]
    [InlineData("table")]
    public void Short_names_in_every_dataset_argument_resolve(string argument)
    {
        var semantic = McpDatasetNameArguments.Expand($$"""{"{{argument}}":"semantic.orders_kpis"}""", TenantA.Value);
        var product = McpDatasetNameArguments.Expand($$"""{"{{argument}}":"products.sales.orders"}""", TenantA.Value);

        Dataset(semantic, argument).ShouldBe(SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis").ToString());
        Dataset(product, argument).ShouldBe(ProductSource.ObjectOf(TenantA, "sales", "orders").ToString());
    }

    [Theory]
    [InlineData("""{"dataset":" semantic.orders_kpis"}""")]
    [InlineData("""{"dataset":"orders_kpis "}""")]
    [InlineData("""{"table":"products.sales.orders "}""")]
    [InlineData("""{"datasets":[" products.sales.orders"]}""")]
    public void Padded_short_names_are_not_rewritten(string args)
    {
        // Rewriting would turn a padded name into a valid catalog id; left as it is, the one strict parser refuses it downstream.
        McpDatasetNameArguments.Expand(args, TenantA.Value).ShouldBeSameAs(args);
    }

    [Fact]
    public void Dataset_list_entries_resolve()
    {
        var result = McpDatasetNameArguments.Expand("""{"datasets":["products.sales.orders","crm.public.customers"]}""", TenantA.Value);

        var list = JsonDocument.Parse(result!).RootElement.GetProperty("datasets");
        list[0].GetString().ShouldBe(ProductSource.ObjectOf(TenantA, "sales", "orders").ToString());
        list[1].GetString().ShouldBe("crm.public.customers");
    }

    [Theory]
    [InlineData("""{"dataset":"crm.public.customers"}""")]
    [InlineData("""{"dataset":"procedure:orders_proc"}""")]
    [InlineData("""{"sql":"SELECT 1 FROM products.sales.orders"}""")]
    [InlineData("""{"dataset":42}""")]
    [InlineData("""{"datasets":["payroll"]}""")]
    [InlineData("""{"table":"payroll"}""")]
    [InlineData("not json")]
    [InlineData("")]
    public void Arguments_without_a_short_name_are_returned_unchanged(string args)
    {
        McpDatasetNameArguments.Expand(args, TenantA.Value).ShouldBeSameAs(args);
    }

    [Fact]
    public void Foreign_hash_is_not_rewritten_to_the_session_tenant()
    {
        var foreign = ProductSource.ObjectOf(TenantB, "sales", "orders").ToString();
        var args = $$"""{"dataset":"{{foreign}}"}""";

        McpDatasetNameArguments.Expand(args, TenantA.Value).ShouldBeSameAs(args);
    }

    [Fact]
    public void Unresolved_session_tenant_resolves_no_short_name()
    {
        var args = """{"dataset":"orders_kpis"}""";

        McpDatasetNameArguments.Expand(args, null).ShouldBeSameAs(args);
        McpDatasetNameArguments.Expand(args, " ").ShouldBeSameAs(args);
    }

    [Fact]
    public void Emitted_dataset_ids_and_sql_names_are_short()
    {
        var product = ProductSource.ObjectOf(TenantA, "sales", "orders");
        var model = SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis");

        McpDatasetCatalog.DatasetId(product).ShouldBe("products.sales.orders");
        McpDatasetCatalog.DatasetId(model).ShouldBe("semantic.orders_kpis");
        McpDatasetCatalog.SqlNameOf(product).ShouldBe("products.sales.orders");
        McpDatasetCatalog.SqlNameOf(model).ShouldBe("semantic.orders_kpis");
        McpDatasetCatalog.DatasetId(new TableIdentifier("Sales", "dbo", "Orders")).ShouldBe("sales.dbo.orders");
    }
}
