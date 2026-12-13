namespace Autheris.Tests.Unit.Catalog;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestSupport;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1762: short names of data products (<c>products.&lt;schema&gt;.&lt;name&gt;</c>) and semantic models (<c>semantic.&lt;model&gt;</c>).
/// The domain hash is added by the server only, a foreign hash is never translated, the mapping never reaches a real table, and no emitted
/// name carries a hash.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogObjectNamesTests
{
    private static readonly string ForeignSchema = SemanticVirtualTables.SchemaOf("foreign-domain");

    [Fact]
    public void Short_product_name_resolves_to_the_domain_product()
    {
        var shortName = new TableIdentifier("products", "sales", "orders");

        CatalogObjectNames.Expand(shortName).ShouldBe(ProductSource.ObjectOf("sales", "orders"));
    }

    [Fact]
    public void Short_semantic_name_and_bare_model_name_resolve_to_the_domain_model()
    {
        CatalogObjectNames.TryParse("semantic.orders_kpis", allowBareModelName: false, out var a).ShouldBeTrue();
        CatalogObjectNames.TryParse("orders_kpis", allowBareModelName: true, out var b).ShouldBeTrue();

        a.ShouldBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
        b.ShouldBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
        CatalogObjectNames.TryParse("orders_kpis", allowBareModelName: false, out _).ShouldBeFalse();
    }

    [Fact]
    public void Strict_parse_accepts_short_names_and_the_own_full_form()
    {
        var ownModel = SemanticVirtualTables.IdentifierFor("orders_kpis");
        var ownProduct = ProductSource.ObjectOf("sales", "orders");

        CatalogObjectNames.TryParseStrict("semantic.orders_kpis", allowBareModelName: false, out var model).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("orders_kpis", allowBareModelName: true, out var bare).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("products.sales.orders", allowBareModelName: false, out var product).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict(ownModel.ToString(), allowBareModelName: false, out var fullModel).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict(ownProduct.ToString(), allowBareModelName: false, out var fullProduct).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("crm.public.customers", allowBareModelName: true, out var ordinary).ShouldBeTrue();

        model.ShouldBe(ownModel);
        bare.ShouldBe(ownModel);
        product.ShouldBe(ownProduct);
        fullModel.ShouldBe(ownModel);
        fullProduct.ShouldBe(ownProduct);
        ordinary.ShouldBe(new TableIdentifier("crm", "public", "customers"));
    }

    [Fact]
    public void Strict_parse_leaves_a_foreign_hash_unknown()
    {
        var foreignModel = new TableIdentifier(SemanticVirtualTables.Domain, ForeignSchema, "orders_kpis");

        CatalogObjectNames.TryParseStrict(foreignModel.ToString(), allowBareModelName: true, out var parsed).ShouldBeTrue();

        parsed.ShouldBe(foreignModel);
        parsed.ShouldNotBe(SemanticVirtualTables.IdentifierFor("orders_kpis"));
    }

    [Theory]
    [InlineData(" semantic.orders_kpis")]
    [InlineData("semantic.orders_kpis ")]
    [InlineData("semantic. orders_kpis")]
    [InlineData(" orders_kpis")]
    [InlineData("orders_kpis\n")]
    [InlineData("semantic/orders_kpis")]
    [InlineData("semantic.orders%5Fkpis")]
    [InlineData("sales.orders")]
    [InlineData(" products.sales.orders")]
    [InlineData("products.sales.orders ")]
    [InlineData("products/sales/orders")]
    [InlineData("crm..customers")]
    [InlineData("")]
    public void Strict_parse_refuses_padding_slash_and_partial_forms(string raw)
    {
        CatalogObjectNames.TryParseStrict(raw, allowBareModelName: true, out _).ShouldBeFalse();
    }

    [Fact]
    public void Strict_parse_refuses_a_bare_model_name_unless_allowed()
    {
        CatalogObjectNames.TryParseStrict("orders_kpis", allowBareModelName: false, out _).ShouldBeFalse();
    }

    [Fact]
    public void Foreign_hash_full_form_is_not_translated()
    {
        var foreignProduct = new TableIdentifier(ProductSource.Name, ForeignSchema, "sales__orders");
        var foreignModel = new TableIdentifier(SemanticVirtualTables.Domain, ForeignSchema, "orders_kpis");

        CatalogObjectNames.Expand(foreignProduct).ShouldBe(foreignProduct);
        CatalogObjectNames.TryParse(foreignModel.ToString(), allowBareModelName: true, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(foreignModel);
        ProductSource.TryParse(CatalogObjectNames.Expand(foreignProduct), out _, out _).ShouldBeFalse();
    }

    [Fact]
    public void Own_full_form_stays_accepted()
    {
        var own = ProductSource.ObjectOf("sales", "orders");

        CatalogObjectNames.TryParse(own.ToString(), allowBareModelName: false, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(own);
    }

    [Theory]
    [InlineData("default", "sales", "orders")]
    [InlineData("crm", "products", "orders")]
    [InlineData("default", "semantic", "orders_kpis")]
    [InlineData("semantic", "sales", "orders_kpis")]
    public void Real_table_is_not_shadowed_by_short_name_mapping(string domain, string schema, string table)
    {
        var real = new TableIdentifier(domain, schema, table);

        CatalogObjectNames.Expand(real).ShouldBe(real);
        CatalogObjectNames.TryParse(real.ToString(), allowBareModelName: true, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(real);
    }

    [Fact]
    public void Product_schema_with_separator_names_no_product()
    {
        // products.a__b.c would otherwise become the object of product a / b__c.
        var crafted = new TableIdentifier("products", "a__b", "c");

        CatalogObjectNames.Expand(crafted).ShouldBe(crafted);
    }

    [Theory]
    [InlineData("procedure:orders_proc")]
    [InlineData("semantic.orders-kpis")]
    [InlineData("orders kpis")]
    [InlineData("a.b.c.d")]
    [InlineData("")]
    public void Malformed_or_non_model_names_do_not_resolve(string text)
    {
        CatalogObjectNames.TryParse(text, allowBareModelName: true, out var id).ShouldBeFalse();
        id.ShouldBe(default);
    }

    [Fact]
    public void Short_name_never_contains_the_domain_hash()
    {
        var product = ProductSource.ObjectOf("sales", "orders");
        var model = SemanticVirtualTables.IdentifierFor("orders_kpis");

        CatalogObjectNames.ShortName(product).ShouldBe("products.sales.orders");
        CatalogObjectNames.ShortName(model).ShouldBe("semantic.orders_kpis");
        CatalogObjectNames.ShortName(product).ShouldNotContain(SemanticVirtualTables.DomainSchema());
        CatalogObjectNames.ShortName(model).ShouldNotContain(SemanticVirtualTables.DomainSchema());
        CatalogObjectNames.ShortName(new TableIdentifier("sales", "dbo", "orders")).ShouldBe("sales.dbo.orders");
    }

    [Fact]
    public void Short_name_round_trips_to_the_same_object()
    {
        var product = ProductSource.ObjectOf("sales", "orders");
        var model = SemanticVirtualTables.IdentifierFor("orders_kpis");

        CatalogObjectNames.TryParse(CatalogObjectNames.ShortName(product), allowBareModelName: false, out var p).ShouldBeTrue();
        CatalogObjectNames.TryParse(CatalogObjectNames.ShortName(model), allowBareModelName: false, out var m).ShouldBeTrue();

        p.ShouldBe(product);
        m.ShouldBe(model);
    }

    [Fact]
    public async Task Catalog_lookup_resolves_short_product_name()
    {
        var product = Product(ProductSource.ObjectOf("sales", "orders"));
        var consents = Wp0.Consents(Wp0.Allow(product.Identifier, "S-USER", "id"));
        var service = CatalogVisibilityTestFactory.Create(Wp0.Tables(product), consents, Wp0.Options());
        var shortName = new TableIdentifier("products", "sales", "orders");

        var row = await service.FindVisibleAsync(new CatalogCaller(Wp0.User("S-USER"), CatalogChannel.Mcp), shortName);

        row!.Value.Table.Identifier.ShouldBe(product.Identifier);
    }

    [Fact]
    public async Task Foreign_hash_answers_like_unknown_in_catalog_lookup()
    {
        var own = Product(ProductSource.ObjectOf("sales", "orders"));
        var foreign = Product(new TableIdentifier(ProductSource.Name, ForeignSchema, "sales__orders"));
        var consents = Wp0.Consents(Wp0.Allow(own.Identifier, "S-USER", "id"));
        var service = CatalogVisibilityTestFactory.Create(Wp0.Tables(own, foreign), consents, Wp0.Options());
        var caller = new CatalogCaller(Wp0.User("S-USER"), CatalogChannel.Mcp);

        var foreignRow = await service.FindVisibleAsync(caller, foreign.Identifier);
        var unknown = await service.FindVisibleAsync(caller, new TableIdentifier(ProductSource.Name, ForeignSchema, "sales__missing"));
        var unknownShort = await service.FindVisibleAsync(caller, new TableIdentifier("products", "sales", "missing"));

        foreignRow.ShouldBeNull();
        unknown.ShouldBeNull();
        unknownShort.ShouldBeNull();
    }

    private static TableMetadata Product(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table
        {
            SourceName = id.Domain,
            SchemaName = id.Schema,
            TableName = id.TableName,
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
    };
}
