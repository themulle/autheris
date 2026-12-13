namespace Autheris.Tests.Unit.GraphQL;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Mcp;
using Autheris.Tests.Common.Fakes;
using HotChocolate.Language;
using Shouldly;
using Xunit;

/// <summary>#1776: the neutral GraphQL names of data products, the document translation and the MCP view of them.</summary>
public sealed class ProductGraphQlNamesTests
{
    private static readonly TableIdentifier Orders = ProductSource.ObjectOf("sales", "orders");
    private static readonly TableIdentifier Salaries = ProductSource.ObjectOf("hr", "salaries");
    private static readonly TableIdentifier RealTable = new("crm", "dbo", "customers");

    private static string Internal(TableIdentifier id) => CatalogSchemaModel.SanitizeGraphQlName($"{id.Domain}_{id.Schema}_{id.TableName}");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { IsActive = true, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
        PrimaryKeyColumns = ["id"]
    };

    private static Task<CatalogSchemaModel> ModelAsync(params TableIdentifier[] ids) =>
        CatalogSchemaModel.BuildAsync(new InMemoryTableMetadataRepository(ids.Select(Table).ToArray()), new InMemoryTableRelationRepository());

    [Fact]
    public async Task The_neutral_name_maps_to_the_product()
    {
        var names = ProductGraphQlNames.For(await ModelAsync(Orders, Salaries, RealTable));
        var scope = names.ForTenant();

        scope.TryToInternal("products_sales_orders", out var orders).ShouldBeTrue();
        orders.ShouldBe(Internal(Orders));
        scope.TryToInternal("products_hr_salaries", out var salaries).ShouldBeTrue();
        salaries.ShouldBe(Internal(Salaries));
        scope.TryToInternal("products_sales_orders_filter", out var filter).ShouldBeTrue();
        filter.ShouldBe(Internal(Orders) + "_filter");
        scope.TryToInternal("crm_dbo_customers", out _).ShouldBeFalse();
        scope.TryToClient(Internal(Salaries) + "_aggregate", out var aggregate).ShouldBeTrue();
        aggregate.ShouldBe("products_hr_salaries_aggregate");
        names.IsProductName(Internal(Orders)).ShouldBeTrue();
        names.IsProductName("crm_dbo_customers").ShouldBeFalse();
    }

    [Fact]
    public async Task A_neutral_name_that_collides_drops_the_product()
    {
        // products.sales.a_b and products.sales_a.b share the neutral name products_sales_a_b; neither is mapped.
        var ab = ProductSource.ObjectOf("sales", "a_b");
        var aB = ProductSource.ObjectOf("sales_a", "b");
        var keep = ProductSource.ObjectOf("sales", "orders");
        var tenant = ProductGraphQlNames.For(await ModelAsync(ab, aB, keep)).ForTenant();

        tenant.TryToInternal("products_sales_a_b", out _).ShouldBeFalse();
        tenant.IsExposed(ab).ShouldBeFalse();
        tenant.IsExposed(aB).ShouldBeFalse();
        tenant.IsExposed(keep).ShouldBeTrue();
    }

    [Fact]
    public async Task Translation_rewrites_roots_types_and_variables_but_never_nested_fields()
    {
        var model = await ModelAsync(Orders, Salaries);
        var names = ProductGraphQlNames.For(model);
        var document = Utf8GraphQLParser.Parse(
            "query Q($w: products_sales_orders_filter!) { products_sales_orders(where: $w) { products_sales_orders ...F } a: products_sales_orders_aggregate { count } } " +
            "fragment F on products_sales_orders { id }");

        var result = ProductGraphQlDocumentTranslator.Translate(document, names, names.ForTenant(), schema: null);

        result.Changed.ShouldBeTrue();
        result.Placeholders.ShouldBeEmpty();
        var printed = result.Document.ToString(indented: false);
        var own = Internal(Orders);
        printed.ShouldContain($"$w: {own}_filter!");
        printed.ShouldContain($"products_sales_orders: {own}(where: $w)");
        printed.ShouldContain("{ products_sales_orders ...F }");
        printed.ShouldContain($"a: {own}_aggregate");
        printed.ShouldContain($"fragment F on {own}");
        printed.ShouldNotContain(Internal(Salaries));
    }

    [Fact]
    public async Task Translation_leaves_documents_without_product_names_untouched()
    {
        var names = ProductGraphQlNames.For(await ModelAsync(Orders, RealTable));
        var document = Utf8GraphQLParser.Parse("{ crm_dbo_customers { id } }");

        var result = ProductGraphQlDocumentTranslator.Translate(document, names, names.ForTenant(), schema: null);

        result.Changed.ShouldBeFalse();
        result.Document.ShouldBeSameAs(document);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Translation_replaces_every_product_schema_name_with_an_unknown_placeholder()
    {
        var names = ProductGraphQlNames.For(await ModelAsync(Orders, Salaries));
        var foreign = Internal(Salaries);
        var own = Internal(Orders);
        var document = Utf8GraphQLParser.Parse($"{{ {foreign} {{ id }} {own} {{ id }} }}");

        var result = ProductGraphQlDocumentTranslator.Translate(document, names, names.ForTenant(), schema: null);

        result.Placeholders.Values.ShouldBe([foreign, own], ignoreOrder: true);
        var printed = result.Document.ToString(indented: false);
        printed.ShouldNotContain(foreign);
        printed.ShouldNotContain(own);
        var scope = new ProductGraphQlNameScope(names, names.ForTenant(), result.Placeholders);
        foreach (var (placeholder, original) in result.Placeholders)
        {
            scope.ToClientText($"The field `{placeholder}` does not exist on the type `Query`.")
                .ShouldBe($"The field `{original}` does not exist on the type `Query`.");
        }

        scope.ToClientText($"The field `x` does not exist on the type `{own}_filter`.").ShouldBe("The field `x` does not exist on the type `products_sales_orders_filter`.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mcp_map_emits_neutral_names_and_resolves_only_them()
    {
        var metadata = new InMemoryTableMetadataRepository(Table(Orders), Table(Salaries));
        using var map = new CatalogGraphQlMap(metadata, new InMemoryTableRelationRepository());

        (await map.GetRootFieldAsync(Orders)).ShouldBe("products_sales_orders");
        var mapping = (await map.GetTableAsync(Salaries))!;
        mapping.QueryField.ShouldBe("products_hr_salaries");
        mapping.TypeName.ShouldBe("products_hr_salaries");
        mapping.FilterType.ShouldBe("products_hr_salaries_filter");
        mapping.Aggregate!.Field.ShouldBe("products_hr_salaries_aggregate");
        mapping.Connection!.Field.ShouldBe("products_hr_salariesConnection");

        (await map.ResolveRootFieldAsync("products_sales_orders")).ShouldBe(Orders);
        (await map.ResolveRootFieldAsync("products_hr_salaries")).ShouldBe(Salaries);
        (await map.ResolveRootFieldAsync(Internal(Salaries))).ShouldBeNull();

        (await map.ResolveDocumentTablesAsync("{ products_sales_orders { id } }"))!.ShouldBe([Orders]);
        (await map.ResolveDocumentTablesAsync($"{{ {Internal(Salaries)} {{ id }} }}")).ShouldBeNull();
    }
}
