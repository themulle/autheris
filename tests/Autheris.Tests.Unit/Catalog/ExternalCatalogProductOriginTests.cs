namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.Products;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class ExternalCatalogProductOriginTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-900-100-10");
    private static readonly Sid AdminSid = new("S-1-5-21-900-100-99");
    private static readonly Sid UserSid = new("S-1-5-21-900-100-42");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static ClaimsPrincipal DelegatedUser() =>
        ExternalCatalogTestHarness.BuildDelegatedUserPrincipal(TenantA.Value, UserSid.Value, scopes: ExternalApiPermissions.CatalogRead);

    private static ClaimsPrincipal AppReader() =>
        ExternalCatalogTestHarness.BuildAppPrincipal(TenantA.Value, "catalog-sync", ExternalApiPermissions.CatalogRead);

    private static ProcedureDefinition ParseOrderProcedure(string productSchema = "sales", string productName = "get_orders")
    {
        const string yaml = """
            name: get_orders
            data_source: erp
            procedure: dbo.usp_GetOrders
            result_table: dbo.orders
            referenced_tables:
              - dbo.orders
              - dbo.customers
            outputs:
              - name: order_id
                type: int
                description: Unique order identifier
                source_table: dbo.orders
                source_column: id
              - name: customer_name
                type: varchar(120)
                description: Customer full name
                source: dbo.customers.name
              - name: note
                description: Unmapped free-text note
            """;

        var parsed = ProcedureDefinitionParser.ParseYaml(yaml, productName, allowRlsNone: false, maxTimeoutSeconds: 60);
        return parsed with
        {
            ProductSchema = productSchema,
            ProductOwner = OwnerGroupSid.Value,
            ProductVisibility = CatalogVisibilityMode.Open,
            TenantId = TenantA.Value
        };
    }

    private static DataProduct MakeProduct(
        string schema,
        string name,
        DataProductKind kind,
        string definition,
        IReadOnlyList<TableIdentifier> baseObjects,
        string description) =>
        new(
            Id: Guid.NewGuid(),
            Tenant: TenantA,
            Schema: schema,
            Name: name,
            Kind: kind,
            Definition: definition,
            DefinitionHash: $"hash-{schema}-{name}",
            BaseObjects: baseObjects,
            Columns: [],
            CreatedBy: AdminSid,
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: description,
            OwnerGroupSid: OwnerGroupSid,
            Visibility: CatalogVisibilityMode.Open);

    [Fact]
    public async Task ExternalCatalog_ProcedureProduct_ExposesOriginOutputsAndReferencedTables_ForUserAndApp()
    {
        var registry = new InMemoryProcedureRegistry();
        var procDef = ParseOrderProcedure();
        registry.Register(procDef);

        var products = new InMemoryDataProductRepository();
        var procProduct = MakeProduct(
            schema: "sales",
            name: "get_orders",
            kind: DataProductKind.Procedure,
            definition: "erp.dbo.usp_GetOrders",
            baseObjects: [new TableIdentifier("erp", "dbo", "usp_GetOrders")],
            description: "Orders procedure product");
        await products.CreateProductAsync(
            procProduct,
            new DataProductVersion(procProduct.Id, 1, procProduct.DefinitionHash, procProduct.Definition, AdminSid, procProduct.Authority, Now));

        await using var harness = ExternalCatalogTestHarness.Create(procedureRegistry: registry, productRepository: products);
        var procMeta = ProductCatalogProjector.Project(procProduct, loadedAt: null, Now, procDef);
        harness.Tables.Tables.Add(procMeta);
        harness.AddTable("erp", "usp_GetOrders", ownerTenantId: TenantA.Value);
        harness.AddTable("erp", "orders", ownerTenantId: TenantA.Value);
        harness.AddTable("erp", "customers", ownerTenantId: TenantA.Value);

        var reader = harness.GetReader();
        var fullReadReader = harness.CreateFullReadReader();
        var callers = new[] { DelegatedUser(), AppReader() };

        foreach (var caller in callers)
        {
            var list = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            list.IsSuccess.ShouldBeTrue();
            var listItem = list.Value!.Items.Single(i => i.ObjectId == procMeta.Identifier.ToString());

            AssertProcedureDto(listItem, procMeta.Identifier, procProduct.Schema);

            var single = await reader.GetObjectAsync(caller, TenantA, procMeta.Identifier.ToString());
            single.IsSuccess.ShouldBeTrue();
            AssertProcedureDto(single.Value!, procMeta.Identifier, procProduct.Schema);
        }

        var fullReadSingle = await fullReadReader.GetObjectAsync(AppReader(), TenantA, procMeta.Identifier.ToString());
        fullReadSingle.IsSuccess.ShouldBeTrue();
        AssertProcedureDto(fullReadSingle.Value!, procMeta.Identifier, procProduct.Schema);
    }

    [Fact]
    public async Task ExternalCatalog_ViewProducts_SingleAndMultiOrigin_ExposeOriginsAndConditionalOrigin()
    {
        var products = new InMemoryDataProductRepository();
        var singleOriginView = MakeProduct(
            schema: "sales",
            name: "v_single_orders",
            kind: DataProductKind.View,
            definition: "SELECT id FROM erp.dbo.orders",
            baseObjects: [new TableIdentifier("erp", "dbo", "orders")],
            description: "Single-origin orders view");
        var multiOriginView = MakeProduct(
            schema: "finance",
            name: "v_customer_billing",
            kind: DataProductKind.View,
            definition: "SELECT * FROM billing.rev.invoices JOIN crm.sales.customers ON 1=1",
            baseObjects:
            [
                new TableIdentifier("billing", "rev", "invoices"),
                new TableIdentifier("crm", "sales", "customers"),
                new TableIdentifier("billing", "rev", "invoices")
            ],
            description: "Multi-origin billing view");

        foreach (var viewProduct in new[] { singleOriginView, multiOriginView })
        {
            await products.CreateProductAsync(
                viewProduct,
                new DataProductVersion(viewProduct.Id, 1, viewProduct.DefinitionHash, viewProduct.Definition, AdminSid, viewProduct.Authority, Now));
        }

        await using var harness = ExternalCatalogTestHarness.Create(productRepository: products);
        var singleMeta = ProductCatalogProjector.Project(singleOriginView, loadedAt: Now, Now);
        var multiMeta = ProductCatalogProjector.Project(multiOriginView, loadedAt: Now, Now);
        harness.Tables.Tables.Add(singleMeta);
        harness.Tables.Tables.Add(multiMeta);
        harness.AddTable("erp", "orders", ownerTenantId: TenantA.Value);
        harness.AddTable("billing", "invoices", ownerTenantId: TenantA.Value, schema: "rev");
        harness.AddTable("crm", "customers", ownerTenantId: TenantA.Value, schema: "sales");

        var reader = harness.GetReader();
        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var page = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery());
            page.IsSuccess.ShouldBeTrue();
            var byId = page.Value!.Items.ToDictionary(static i => i.ObjectId);

            var singleDto = byId[singleMeta.Identifier.ToString()];
            singleDto.Kind.ShouldBe("table");
            singleDto.Origin.ShouldBe(new ExternalCatalogOriginDto("erp", "dbo", "orders"));
            singleDto.Origins.ShouldBe([new ExternalCatalogOriginDto("erp", "dbo", "orders")]);
            singleDto.ReferencedTables.ShouldBeNull();

            var multiDto = byId[multiMeta.Identifier.ToString()];
            multiDto.Origin.ShouldBeNull();
            multiDto.Origins.ShouldBe(
            [
                new ExternalCatalogOriginDto("billing", "rev", "invoices"),
                new ExternalCatalogOriginDto("crm", "sales", "customers")
            ]);
            multiDto.ReferencedTables.ShouldBeNull();

            var fetchedMulti = await reader.GetObjectAsync(caller, TenantA, multiMeta.Identifier.ToString());
            fetchedMulti.IsSuccess.ShouldBeTrue();
            fetchedMulti.Value!.Origin.ShouldBeNull();
            fetchedMulti.Value.Origins.ShouldBe(multiDto.Origins);
        }
    }

    [Fact]
    public async Task ExternalCatalog_FacetsAndDomainSchemaFiltering_GroupByOriginAndPreserveCanonicalFilter()
    {
        var registry = new InMemoryProcedureRegistry();
        var procDef = ParseOrderProcedure();
        registry.Register(procDef);

        var products = new InMemoryDataProductRepository();
        var procProduct = MakeProduct(
            schema: "sales",
            name: "get_orders",
            kind: DataProductKind.Procedure,
            definition: "erp.dbo.usp_GetOrders",
            baseObjects: [new TableIdentifier("erp", "dbo", "usp_GetOrders")],
            description: "Orders procedure product");
        var erpView = MakeProduct(
            schema: "sales",
            name: "v_erp_orders",
            kind: DataProductKind.View,
            definition: "SELECT id FROM erp.dbo.orders",
            baseObjects: [new TableIdentifier("erp", "dbo", "orders")],
            description: "Orders view product");
        var crossDomainView = MakeProduct(
            schema: "finance",
            name: "v_cross_billing",
            kind: DataProductKind.View,
            definition: "SELECT * FROM billing.rev.invoices JOIN crm.sales.customers ON 1=1",
            baseObjects:
            [
                new TableIdentifier("billing", "rev", "invoices"),
                new TableIdentifier("crm", "sales", "customers")
            ],
            description: "Cross-domain billing view");

        foreach (var p in new[] { procProduct, erpView, crossDomainView })
        {
            await products.CreateProductAsync(
                p,
                new DataProductVersion(p.Id, 1, p.DefinitionHash, p.Definition, AdminSid, p.Authority, Now));
        }

        await using var harness = ExternalCatalogTestHarness.Create(
            catalogSnapshot: true,
            procedureRegistry: registry,
            productRepository: products);
        var physicalOrders = harness.AddTable("erp", "orders", ownerTenantId: TenantA.Value);
        var procSource = harness.AddTable("erp", "usp_GetOrders", ownerTenantId: TenantA.Value);
        var invoices = harness.AddTable("billing", "invoices", ownerTenantId: TenantA.Value, schema: "rev");
        var customers = harness.AddTable("crm", "customers", ownerTenantId: TenantA.Value, schema: "sales");
        var procMeta = ProductCatalogProjector.Project(procProduct, loadedAt: null, Now, procDef);
        var erpViewMeta = ProductCatalogProjector.Project(erpView, loadedAt: Now, Now);
        var crossViewMeta = ProductCatalogProjector.Project(crossDomainView, loadedAt: Now, Now);
        harness.Tables.Tables.AddRange([procMeta, erpViewMeta, crossViewMeta]);

        var reader = harness.GetReader();
        foreach (var caller in new[] { DelegatedUser(), AppReader() })
        {
            var facets = await reader.GetFacetsAsync(caller, TenantA);
            facets.IsSuccess.ShouldBeTrue();
            facets.Value!.TotalCount.ShouldBe(7);
            facets.Value.Domains.Sum(static d => d.Count).ShouldBe(7);
            facets.Value.Domains.SelectMany(static d => d.Schemas).Sum(static s => s.Count).ShouldBe(7);
            facets.Value.Domains.ShouldNotContain(d => d.Domain == ProductSource.Name);

            var erpFacet = facets.Value.Domains.Single(d => d.Domain == "erp");
            erpFacet.Count.ShouldBe(4);
            erpFacet.Schemas.Single(s => s.Schema == "dbo").Count.ShouldBe(4);

            var billingFacet = facets.Value.Domains.Single(d => d.Domain == "billing");
            billingFacet.Count.ShouldBe(2);
            billingFacet.Schemas.Single(s => s.Schema == "rev").Count.ShouldBe(2);

            var erpList = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: "erp", Schema: "dbo"));
            erpList.IsSuccess.ShouldBeTrue();
            erpList.Value!.Items.Select(static i => i.ObjectId).OrderBy(static x => x).ShouldBe(
                new[] { physicalOrders.Identifier.ToString(), procSource.Identifier.ToString(), procMeta.Identifier.ToString(), erpViewMeta.Identifier.ToString() }.OrderBy(static x => x).ToArray());

            var crmList = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: "crm", Schema: "sales"));
            crmList.IsSuccess.ShouldBeTrue();
            crmList.Value!.Items.Select(static i => i.ObjectId).OrderBy(static x => x).ShouldBe(
                new[] { customers.Identifier.ToString(), crossViewMeta.Identifier.ToString() }.OrderBy(static x => x).ToArray());

            var mismatchedPair = await reader.ListObjectsAsync(caller, TenantA, new ExternalCatalogListQuery(Domain: "billing", Schema: "sales"));
            mismatchedPair.IsSuccess.ShouldBeTrue();
            mismatchedPair.Value!.Items.ShouldBeEmpty();

            var canonicalProducts = await reader.ListObjectsAsync(
                caller,
                TenantA,
                new ExternalCatalogListQuery(Domain: ProductSource.Name, Schema: procMeta.Identifier.Schema));
            canonicalProducts.IsSuccess.ShouldBeTrue();
            canonicalProducts.Value!.Items.Count.ShouldBe(3);
        }

        // Verify user query without snapshot + search index still finds origin-filtered products.
        var tablesWithoutSnapshot = new FakeDiscoveryTableRepository();
        tablesWithoutSnapshot.Tables.AddRange([physicalOrders, procSource, invoices, customers, procMeta, erpViewMeta, crossViewMeta]);
        var searchEngine = new CatalogSearchEngine(
            new Autheris.Infrastructure.AI.LocalDeterministicEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions()),
            NullLogger<CatalogSearchEngine>.Instance);
        await searchEngine.RebuildIndexAsync(tablesWithoutSnapshot.Tables);
        var discoveryNoSnapshot = new DiscoveryService(
            tablesWithoutSnapshot,
            FakeAccessDecisionPoint.AllowAll(),
            new FakeDiscoveryConsentRepository(),
            new FakeDiscoveryApprovalRepository(),
            new FakeDiscoveryOwnershipRepository(),
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions()),
            searchEngine: searchEngine,
            logger: NullLogger<DiscoveryService>.Instance,
            procedureRegistry: registry,
            productRepository: products);

        var callerCtx = DiscoveryTestBuilder.Caller(DelegatedUser());
        var listNoSnapshot = await discoveryNoSnapshot.ListAsync(
            new DiscoveryQuery(Domain: "erp", Schema: "dbo", Search: "Orders", Surface: DiscoverySurface.Rest),
            callerCtx);
        listNoSnapshot.Items.Select(static o => o.Name).ShouldContain("sales__get_orders");

        var searchHits = await discoveryNoSnapshot.SearchAsync(
            "Orders",
            new DiscoverySearchOptions(Domain: "erp", Surface: DiscoverySurface.Search),
            callerCtx);
        searchHits.Select(static o => o.Name).ShouldContain("sales__get_orders");
    }

    [Fact]
    public async Task ExternalCatalog_ProcedureWithoutRegistryEntry_FallsBackToProductBaseObjectForOrigin()
    {
        var products = new InMemoryDataProductRepository();
        var procProduct = MakeProduct(
            schema: "sales",
            name: "fallback_proc",
            kind: DataProductKind.Procedure,
            definition: "erp.dbo.usp_Fallback",
            baseObjects: [new TableIdentifier("erp", "dbo", "usp_Fallback")],
            description: "Fallback procedure");
        await products.CreateProductAsync(
            procProduct,
            new DataProductVersion(procProduct.Id, 1, procProduct.DefinitionHash, procProduct.Definition, AdminSid, procProduct.Authority, Now));

        await using var harness = ExternalCatalogTestHarness.Create(productRepository: products);
        var procMeta = ProductCatalogProjector.Project(procProduct, loadedAt: null, Now, procedure: null);
        harness.Tables.Tables.Add(procMeta);
        harness.AddTable("erp", "usp_Fallback", ownerTenantId: TenantA.Value);

        var dto = await harness.GetReader().GetObjectAsync(AppReader(), TenantA, procMeta.Identifier.ToString());
        dto.IsSuccess.ShouldBeTrue();
        dto.Value!.Origin.ShouldBe(new ExternalCatalogOriginDto("erp", "dbo", "usp_Fallback"));
        dto.Value.ReferencedTables.ShouldBeNull();
    }

    private static void AssertProcedureDto(ExternalCatalogObjectDto dto, TableIdentifier expectedId, string expectedProductSchema)
    {
        dto.ObjectId.ShouldBe(expectedId.ToString());
        dto.Kind.ShouldBe("procedure");
        dto.Domain.ShouldBe(ProductSource.Name);
        dto.Schema.ShouldBe(expectedId.Schema);
        dto.Name.ShouldBe($"{expectedProductSchema}__get_orders");
        dto.SamplesAvailable.ShouldBeFalse();
        dto.Origins.ShouldBeNull();
        dto.Origin.ShouldBe(new ExternalCatalogOriginDto("erp", "dbo", "usp_GetOrders"));
        dto.ReferencedTables.ShouldBe(["dbo.orders", "dbo.customers"]);

        dto.Outputs.ShouldNotBeNull();
        dto.Outputs!.Select(static o => (o.Name, o.Type, o.Description, o.Source)).ShouldBe(
        [
            ("order_id", "int", "Unique order identifier", "dbo.orders.id"),
            ("customer_name", "varchar(120)", "Customer full name", "dbo.customers.name"),
            ("note", "unknown", "Unmapped free-text note", (string?)null)
        ]);
    }
}
