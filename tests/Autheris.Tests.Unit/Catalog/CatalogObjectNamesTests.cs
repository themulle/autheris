namespace Autheris.Tests.Unit.Catalog;

using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestSupport;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1762: short names of data products (<c>products.&lt;schema&gt;.&lt;name&gt;</c>) and semantic models (<c>semantic.&lt;model&gt;</c>).
/// The tenant hash is added from the server-resolved tenant only, a foreign hash is never translated, the mapping never reaches a real
/// table, and no emitted name carries a hash.
/// </summary>
[Trait("Category", "Security")]
public sealed class CatalogObjectNamesTests
{
    private static readonly TenantId TenantA = Wp0.TenantA;
    private static readonly TenantId TenantB = Wp0.TenantB;

    [Fact]
    public void Short_product_name_resolves_per_tenant()
    {
        var shortName = new TableIdentifier("products", "sales", "orders");

        var a = CatalogObjectNames.Expand(shortName, TenantA);
        var b = CatalogObjectNames.Expand(shortName, TenantB);

        a.ShouldBe(ProductSource.ObjectOf(TenantA, "sales", "orders"));
        b.ShouldBe(ProductSource.ObjectOf(TenantB, "sales", "orders"));
        a.ShouldNotBe(b);
    }

    [Fact]
    public void Short_semantic_name_and_bare_model_name_resolve_per_tenant()
    {
        CatalogObjectNames.TryParse("semantic.orders_kpis", TenantA, allowBareModelName: false, out var a).ShouldBeTrue();
        CatalogObjectNames.TryParse("orders_kpis", TenantB, allowBareModelName: true, out var b).ShouldBeTrue();

        a.ShouldBe(SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis"));
        b.ShouldBe(SemanticVirtualTables.IdentifierFor(TenantB, "orders_kpis"));
        CatalogObjectNames.TryParse("orders_kpis", TenantA, allowBareModelName: false, out _).ShouldBeFalse();
    }

    [Fact]
    public void Strict_parse_accepts_short_names_and_the_own_tenant_full_form()
    {
        var ownModel = SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis");
        var ownProduct = ProductSource.ObjectOf(TenantA, "sales", "orders");

        CatalogObjectNames.TryParseStrict("semantic.orders_kpis", TenantA, allowBareModelName: false, out var model).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("orders_kpis", TenantA, allowBareModelName: true, out var bare).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("products.sales.orders", TenantA, allowBareModelName: false, out var product).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict(ownModel.ToString(), TenantA, allowBareModelName: false, out var fullModel).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict(ownProduct.ToString(), TenantA, allowBareModelName: false, out var fullProduct).ShouldBeTrue();
        CatalogObjectNames.TryParseStrict("crm.public.customers", TenantA, allowBareModelName: true, out var ordinary).ShouldBeTrue();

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
        var foreignModel = SemanticVirtualTables.IdentifierFor(TenantB, "orders_kpis");

        CatalogObjectNames.TryParseStrict(foreignModel.ToString(), TenantA, allowBareModelName: true, out var parsed).ShouldBeTrue();

        parsed.ShouldBe(foreignModel);
        parsed.ShouldNotBe(SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis"));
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
        CatalogObjectNames.TryParseStrict(raw, TenantA, allowBareModelName: true, out _).ShouldBeFalse();
    }

    [Fact]
    public void Strict_parse_resolves_no_short_semantic_name_without_a_tenant()
    {
        CatalogObjectNames.TryParseStrict("semantic.orders_kpis", default, allowBareModelName: true, out _).ShouldBeFalse();
        CatalogObjectNames.TryParseStrict("orders_kpis", TenantA, allowBareModelName: false, out _).ShouldBeFalse();
    }

    [Fact]
    public void Foreign_hash_full_form_is_not_translated()
    {
        var foreignProduct = ProductSource.ObjectOf(TenantB, "sales", "orders");
        var foreignModel = SemanticVirtualTables.IdentifierFor(TenantB, "orders_kpis");

        CatalogObjectNames.Expand(foreignProduct, TenantA).ShouldBe(foreignProduct);
        CatalogObjectNames.TryParse(foreignModel.ToString(), TenantA, allowBareModelName: true, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(foreignModel);
        ProductSource.TryParse(CatalogObjectNames.Expand(foreignProduct, TenantA), TenantA, out _, out _).ShouldBeFalse();
    }

    [Fact]
    public void Own_full_form_stays_accepted()
    {
        var own = ProductSource.ObjectOf(TenantA, "sales", "orders");

        CatalogObjectNames.TryParse(own.ToString(), TenantA, allowBareModelName: false, out var parsed).ShouldBeTrue();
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

        CatalogObjectNames.Expand(real, TenantA).ShouldBe(real);
        CatalogObjectNames.TryParse(real.ToString(), TenantA, allowBareModelName: true, out var parsed).ShouldBeTrue();
        parsed.ShouldBe(real);
    }

    [Fact]
    public void Product_schema_with_separator_names_no_product()
    {
        // products.a__b.c would otherwise become the object of product a / b__c.
        var crafted = new TableIdentifier("products", "a__b", "c");

        CatalogObjectNames.Expand(crafted, TenantA).ShouldBe(crafted);
    }

    [Theory]
    [InlineData("procedure:orders_proc")]
    [InlineData("semantic.orders-kpis")]
    [InlineData("orders kpis")]
    [InlineData("a.b.c.d")]
    [InlineData("")]
    public void Malformed_or_non_model_names_do_not_resolve(string text)
    {
        CatalogObjectNames.TryParse(text, TenantA, allowBareModelName: true, out var id).ShouldBeFalse();
        id.ShouldBe(default);
    }

    [Fact]
    public void Unresolved_tenant_resolves_no_short_name()
    {
        var shortName = new TableIdentifier("products", "sales", "orders");

        CatalogObjectNames.Expand(shortName, default).ShouldBe(shortName);
        CatalogObjectNames.TryParse("semantic.orders_kpis", default, allowBareModelName: true, out _).ShouldBeFalse();
        CatalogObjectNames.TryParse("orders_kpis", default, allowBareModelName: true, out _).ShouldBeFalse();
    }

    [Fact]
    public void Short_name_never_contains_tenant_hash()
    {
        var product = ProductSource.ObjectOf(TenantA, "sales", "orders");
        var model = SemanticVirtualTables.IdentifierFor(TenantB, "orders_kpis");

        CatalogObjectNames.ShortName(product).ShouldBe("products.sales.orders");
        CatalogObjectNames.ShortName(model).ShouldBe("semantic.orders_kpis");
        CatalogObjectNames.ShortName(product).ShouldNotContain(SemanticVirtualTables.TenantSchema(TenantA));
        CatalogObjectNames.ShortName(model).ShouldNotContain(SemanticVirtualTables.TenantSchema(TenantB));
        CatalogObjectNames.ShortName(new TableIdentifier("sales", "dbo", "orders")).ShouldBe("sales.dbo.orders");
    }

    [Fact]
    public void Short_name_round_trips_to_the_same_object()
    {
        var product = ProductSource.ObjectOf(TenantA, "sales", "orders");
        var model = SemanticVirtualTables.IdentifierFor(TenantA, "orders_kpis");

        CatalogObjectNames.TryParse(CatalogObjectNames.ShortName(product), TenantA, allowBareModelName: false, out var p).ShouldBeTrue();
        CatalogObjectNames.TryParse(CatalogObjectNames.ShortName(model), TenantA, allowBareModelName: false, out var m).ShouldBeTrue();

        p.ShouldBe(product);
        m.ShouldBe(model);
    }

    [Fact]
    public async Task Catalog_lookup_resolves_short_product_name_in_own_tenant_only()
    {
        var productA = Product(TenantA);
        var productB = Product(TenantB);
        var consents = Wp0.Consents(
            Wp0.Allow(productA.Identifier, "S-USER", TenantA, "id"),
            Wp0.Allow(productB.Identifier, "S-USER-B", TenantB, "id"));
        var service = CatalogVisibilityTestFactory.Create(Wp0.Tables(productA, productB), consents, Options());
        var shortName = new TableIdentifier("products", "sales", "orders");

        var a = await service.FindVisibleAsync(new CatalogCaller(Wp0.User("S-USER", "tenant-a"), TenantA, CatalogChannel.Mcp), shortName);
        var b = await service.FindVisibleAsync(new CatalogCaller(Wp0.User("S-USER-B", "tenant-b"), TenantB, CatalogChannel.Mcp), shortName);

        a!.Value.Table.Identifier.ShouldBe(productA.Identifier);
        b!.Value.Table.Identifier.ShouldBe(productB.Identifier);
    }

    [Fact]
    public async Task Foreign_hash_answers_like_unknown_in_catalog_lookup()
    {
        var productA = Product(TenantA);
        var productB = Product(TenantB);
        var consents = Wp0.Consents(Wp0.Allow(productA.Identifier, "S-USER", TenantA, "id"));
        var service = CatalogVisibilityTestFactory.Create(Wp0.Tables(productA, productB), consents, Options());
        var caller = new CatalogCaller(Wp0.User("S-USER", "tenant-a"), TenantA, CatalogChannel.Mcp);

        var foreign = await service.FindVisibleAsync(caller, productB.Identifier);
        var unknown = await service.FindVisibleAsync(caller, ProductSource.ObjectOf(TenantB, "sales", "missing"));
        var unknownShort = await service.FindVisibleAsync(caller, new TableIdentifier("products", "sales", "missing"));

        foreign.ShouldBeNull();
        unknown.ShouldBeNull();
        unknownShort.ShouldBeNull();
    }

    private static GatewayOptions Options() => new()
    {
        Tenancy = TenancyShape.Multi.Options(),
        Catalog = new DataCatalogOptions { SharedTables = [] }
    };

    private static TableMetadata Product(TenantId tenant)
    {
        var id = ProductSource.ObjectOf(tenant, "sales", "orders");
        return new TableMetadata
        {
            Identifier = id,
            OwnerTenantId = tenant.Value,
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
}
