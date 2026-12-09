using System.Buffers;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Products;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Sql;

public sealed class SqlDatasetFactsTests
{
    private const string FilterText = "Row filter applies (defined by data owner).";
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");
    private static readonly TableIdentifier Customers = new("sales", "public", "customers");
    private static readonly TableIdentifier Secret = new("hr", "public", "salaries");
    private static readonly CatalogCaller Caller = new(new ClaimsPrincipal(new ClaimsIdentity()), new TenantId("t1"), CatalogChannel.Rest);

    private sealed class VisibilityStub(params TableMetadata[] visible) : ICatalogVisibilityService
    {
        public bool Throw { get; init; }

        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default)
        {
            if (Throw)
            {
                throw new InvalidOperationException("boom");
            }

            var hit = visible.FirstOrDefault(t => t.Identifier.Equals(table));
            return ValueTask.FromResult<CatalogVisibleRow?>(hit is null ? null : new CatalogVisibleRow(hit, CatalogOutputShape.Full));
        }

        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private static TableMetadata Meta(TableIdentifier id, params string[] tags) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, SourceType = "PostgreSql" },
        CatalogTags = tags,
    };

    private static DatasetAccessFacts Fact(TableIdentifier id, params string[] filters) => new(id, [], filters);

    [Fact]
    public async Task JoinOfTaggedAndUntaggedTable_ReportsDatasetTagsAndRowFilterPerTable()
    {
        var visibility = new VisibilityStub(Meta(Orders, "certified"), Meta(Customers));

        var tables = await SqlDatasetFacts.ResolveAsync(visibility, Caller, [Fact(Orders, FilterText), Fact(Customers)], default);

        tables.Count.ShouldBe(2);
        tables[0].Tags.ShouldBe(["certified"]);
        tables[0].RowFilterApplied.ShouldBeTrue();
        tables[0].RowFilters.ShouldBe([FilterText]);
        tables[1].Dataset.ShouldBe("sales.public.customers");
        tables[1].Tags.ShouldBeEmpty();
        tables[1].RowFilterApplied.ShouldBeFalse();
        tables[1].RowFilters.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvisibleTable_HasNoEntryAndIsNotNamed()
    {
        var visibility = new VisibilityStub(Meta(Orders));

        var tables = await SqlDatasetFacts.ResolveAsync(visibility, Caller, [Fact(Orders), Fact(Secret, FilterText)], default);

        tables.Select(t => t.Dataset).ShouldBe(["sales.public.orders"]);
        JsonSerializer.Serialize(SqlDatasetFacts.ToResponse(tables, false)).ShouldNotContain("salaries");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task VisibilityFailureOrMissingService_FailsClosedWithNoFacts()
    {
        (await SqlDatasetFacts.ResolveAsync(new VisibilityStub(Meta(Orders)) { Throw = true }, Caller, [Fact(Orders)], default)).ShouldBeEmpty();
        (await SqlDatasetFacts.ResolveAsync(null, Caller, [Fact(Orders)], default)).ShouldBeEmpty();
        (await SqlDatasetFacts.ResolveAsync(new VisibilityStub(Meta(Orders)), Caller, null, default)).ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SameTableTwice_IsReportedOnceAndTagsAreBounded()
    {
        var manyTags = Enumerable.Range(0, 200).Select(i => new string('x', 300) + i).ToArray();
        var visibility = new VisibilityStub(Meta(Orders, manyTags));

        var tables = await SqlDatasetFacts.ResolveAsync(visibility, Caller, [Fact(Orders), Fact(Orders)], default);

        tables.Count.ShouldBe(1);
        tables[0].Tags.Count.ShouldBe(64);
        tables[0].Tags.ShouldAllBe(t => t.Length <= 128);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Response_CarriesOnlyFixedFields_NoSqlOrValues()
    {
        var visibility = new VisibilityStub(Meta(Orders, "certified"));
        var tables = await SqlDatasetFacts.ResolveAsync(visibility, Caller, [Fact(Orders, FilterText)], default);

        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(SqlDatasetFacts.ToResponse(tables, true)));

        doc.RootElement.EnumerateObject().Select(p => p.Name).ShouldBe(["truncated", "tables"], ignoreOrder: true);
        doc.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        var entry = doc.RootElement.GetProperty("tables")[0];
        entry.EnumerateObject().Select(p => p.Name).ShouldBe(["dataset", "tags", "rowFilterApplied", "rowFilters"], ignoreOrder: true);
        entry.GetProperty("rowFilters")[0].GetProperty("description").GetString().ShouldBe(FilterText);
    }

    private sealed class StubProtectionProvider(
        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? batch = null,
        IReadOnlyDictionary<TableIdentifier, EffectiveProtection>? single = null,
        bool throwBatch = false,
        bool throwSingle = false) : IProtectionSnapshotProvider
    {
        public readonly List<TableIdentifier> RequestedGetTables = [];
        public readonly List<TableIdentifier> RequestedBatchTables = [];

        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default)
        {
            RequestedGetTables.Add(table);
            if (throwSingle)
            {
                throw new InvalidOperationException("protection-single-failure");
            }

            if (single is not null && single.TryGetValue(table, out var p))
            {
                return ValueTask.FromResult(p);
            }

            return ValueTask.FromResult(EffectiveProtectionResolver.Resolve(ContainerDefaults.Unassigned, null, null, null));
        }

        public ValueTask<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>> ResolveManyAsync(
            TenantId tenant, IReadOnlyList<TableMetadata> tables, CancellationToken ct = default)
        {
            RequestedBatchTables.AddRange(tables.Select(t => t.Identifier));
            if (throwBatch)
            {
                throw new InvalidOperationException("protection-batch-failure");
            }

            return ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, EffectiveProtection>>(
                batch ?? new Dictionary<TableIdentifier, EffectiveProtection>());
        }

        public void InvalidateTenant(string tenantId) { }
        public void InvalidateAll() { }
    }

    private static EffectiveProtection ProtectionFor(ContainerKind kind, Guid id) =>
        new(
            new ContainerRef(kind, id),
            null,
            ProtectionClass.Confidential,
            ProtectionClass.Confidential,
            null,
            new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            CatalogVisibilityMode.OnRequest);

    private static string WriteFactsJson(IReadOnlyList<SqlDatasetFact> tables, bool truncated)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            w.WriteStartObject();
            WebSqlResultJson.WriteDatasetFacts(w, tables, truncated);
            w.WriteEndObject();
        }

        using var doc = JsonDocument.Parse(buffer.WrittenSpan.ToArray());
        return doc.RootElement.GetProperty("datasetFacts").GetRawText();
    }

    [Fact]
    public async Task DomainAssignedAndUnassignedTables_EmitDomainContainerOrOmitContainer()
    {
        var domainId = Guid.NewGuid();
        var ordersMeta = Meta(Orders, "finance");
        var customersMeta = Meta(Customers);
        var visibility = new VisibilityStub(ordersMeta, customersMeta);
        var protection = new StubProtectionProvider(
            batch: new Dictionary<TableIdentifier, EffectiveProtection>
            {
                [Orders] = ProtectionFor(ContainerKind.Domain, domainId)
            },
            single: new Dictionary<TableIdentifier, EffectiveProtection>
            {
                [Customers] = EffectiveProtectionResolver.Resolve(ContainerDefaults.Unassigned, null, null, null)
            });

        var tables = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(Orders), Fact(Customers)],
            new SqlDatasetFactsContext(ProtectionProvider: protection),
            default);

        tables.Count.ShouldBe(2);
        tables[0].Container.ShouldBe(new SqlDatasetFactContainer("DOMAIN", domainId));
        tables[1].Container.ShouldBeNull();

        var responseJson = JsonSerializer.Serialize(SqlDatasetFacts.ToResponse(tables, false));
        var writerJson = WriteFactsJson(tables, false);
        writerJson.ShouldBe(responseJson);

        using var doc = JsonDocument.Parse(writerJson);
        var arr = doc.RootElement.GetProperty("tables");
        arr[0].GetProperty("container").GetProperty("kind").GetString().ShouldBe("DOMAIN");
        arr[0].GetProperty("container").GetProperty("id").GetGuid().ShouldBe(domainId);
        arr[0].TryGetProperty("origin", out _).ShouldBeFalse();
        arr[0].TryGetProperty("origins", out _).ShouldBeFalse();
        arr[1].TryGetProperty("container", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProtectionProviderNullOrThrowing_FailsClosedAndOmitsContainer()
    {
        var visibility = new VisibilityStub(Meta(Orders));

        var noContext = await SqlDatasetFacts.ResolveAsync(visibility, Caller, [Fact(Orders)], context: null, default);
        noContext.ShouldHaveSingleItem().Container.ShouldBeNull();

        var throwingBoth = new StubProtectionProvider(throwBatch: true, throwSingle: true);
        var failedBoth = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(Orders)],
            new SqlDatasetFactsContext(ProtectionProvider: throwingBoth),
            default);
        failedBoth.ShouldHaveSingleItem().Container.ShouldBeNull();

        // Batch throws, single succeeds -> fallback resolves container cleanly.
        var domainId = Guid.NewGuid();
        var batchThrowsSingleWorks = new StubProtectionProvider(
            throwBatch: true,
            single: new Dictionary<TableIdentifier, EffectiveProtection>
            {
                [Orders] = ProtectionFor(ContainerKind.Domain, domainId)
            });
        var recovered = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(Orders)],
            new SqlDatasetFactsContext(ProtectionProvider: batchThrowsSingleWorks),
            default);
        recovered.ShouldHaveSingleItem().Container.ShouldBe(new SqlDatasetFactContainer("DOMAIN", domainId));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvisibleTable_NeverQueriesProtectionOrOriginsAndIsOmitted()
    {
        var domainId = Guid.NewGuid();
        var prodId = Guid.NewGuid();
        var procObj = ProductSource.ObjectOf(Caller.Tenant, "sales", "hidden_proc");
        var semanticObj = SemanticVirtualTables.IdentifierFor(Caller.Tenant, "hidden_model");
        var visibility = new VisibilityStub(Meta(Orders));
        var protection = new StubProtectionProvider(single: new Dictionary<TableIdentifier, EffectiveProtection>
        {
            [Orders] = ProtectionFor(ContainerKind.Domain, domainId),
            [Secret] = ProtectionFor(ContainerKind.Domain, Guid.NewGuid()),
            [procObj] = ProtectionFor(ContainerKind.DataProduct, prodId),
            [semanticObj] = ProtectionFor(ContainerKind.DataProduct, Guid.NewGuid())
        });

        var tables = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(Orders), Fact(Secret, FilterText), Fact(procObj), Fact(semanticObj)],
            new SqlDatasetFactsContext(ProtectionProvider: protection),
            default);

        tables.Select(t => t.Dataset).ShouldBe(["sales.public.orders"]);
        protection.RequestedBatchTables.ShouldBe([Orders]);
        protection.RequestedGetTables.ShouldBe([Orders]);

        var json = WriteFactsJson(tables, false);
        json.ShouldNotContain("salaries");
        json.ShouldNotContain("hidden_proc");
        json.ShouldNotContain("hidden_model");
        json.ShouldNotContain(prodId.ToString());
    }

    [Fact]
    public async Task ProcedureAndViewProducts_EmitDataProductContainerAndOriginParity()
    {
        var procProductId = Guid.NewGuid();
        var singleViewId = Guid.NewGuid();
        var multiViewId = Guid.NewGuid();

        var procObj = ProductSource.ObjectOf(Caller.Tenant, "sales", "orders_in_region");
        var singleViewObj = ProductSource.ObjectOf(Caller.Tenant, "sales", "single_orders_view");
        var multiViewObj = ProductSource.ObjectOf(Caller.Tenant, "finance", "multi_orders_view");

        var products = new InMemoryDataProductRepository();
        var procProduct = new DataProduct(
            procProductId, Caller.Tenant, "sales", "orders_in_region", DataProductKind.Procedure,
            "erp.dbo.usp_OrdersInRegion", "h1", [new TableIdentifier("erp", "dbo", "usp_OrdersInRegion")],
            [], new Sid("owner"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, new Sid("owner"));
        var singleViewProduct = new DataProduct(
            singleViewId, Caller.Tenant, "sales", "single_orders_view", DataProductKind.View,
            "SELECT * FROM erp.dbo.orders", "h2", [new TableIdentifier("erp", "dbo", "orders")],
            [], new Sid("owner"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, new Sid("owner"));
        var multiViewProduct = new DataProduct(
            multiViewId, Caller.Tenant, "finance", "multi_orders_view", DataProductKind.View,
            "SELECT * FROM billing.rev.invoices JOIN crm.sales.customers ON 1=1", "h3",
            [new TableIdentifier("billing", "rev", "invoices"), new TableIdentifier("crm", "sales", "customers")],
            [], new Sid("owner"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, new Sid("owner"));

        foreach (var p in new[] { procProduct, singleViewProduct, multiViewProduct })
        {
            await products.CreateProductAsync(p, new DataProductVersion(p.Id, 1, p.DefinitionHash, p.Definition, p.CreatedBy, p.Authority, DateTimeOffset.UnixEpoch));
        }

        var procDef = new ProcedureDefinition(
            "orders_in_region", "Orders", "dbo.usp_OrdersInRegion", ProcedureMode.Read, "erp",
            [], [], ProcedureRlsMode.SessionContext, "dbo.orders", [], [], 30, ["id"])
        {
            ProductSchema = "sales",
            TenantId = Caller.Tenant.Value
        };
        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(true, [], ["id"], ["dbo.orders"], new Dictionary<string, string>()));

        var procMeta = ProductCatalogProjector.Project(procProduct, null, DateTimeOffset.UnixEpoch, procDef) with
        {
            Table = ProductCatalogProjector.Project(procProduct, null, DateTimeOffset.UnixEpoch, procDef).Table with { IsActive = true }
        };
        var singleMeta = ProductCatalogProjector.Project(singleViewProduct, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);
        var multiMeta = ProductCatalogProjector.Project(multiViewProduct, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch);

        var visibility = new VisibilityStub(
            procMeta, singleMeta, multiMeta,
            Meta(new TableIdentifier("erp", "dbo", "usp_OrdersInRegion")),
            Meta(new TableIdentifier("erp", "dbo", "orders")),
            Meta(new TableIdentifier("billing", "rev", "invoices")),
            Meta(new TableIdentifier("crm", "sales", "customers")));
        var protection = new StubProtectionProvider(single: new Dictionary<TableIdentifier, EffectiveProtection>
        {
            [procObj] = ProtectionFor(ContainerKind.DataProduct, procProductId),
            [singleViewObj] = ProtectionFor(ContainerKind.DataProduct, singleViewId),
            [multiViewObj] = ProtectionFor(ContainerKind.DataProduct, multiViewId)
        });

        var resolved = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(procObj), Fact(singleViewObj), Fact(multiViewObj)],
            new SqlDatasetFactsContext(ProtectionProvider: protection, ProcedureRegistry: registry, ProductRepository: products),
            default);

        resolved.Count.ShouldBe(3);

        resolved[0].Container.ShouldBe(new SqlDatasetFactContainer("DATA_PRODUCT", procProductId));
        resolved[0].Origin.ShouldBe(new DiscoveryObjectOrigin("erp", "dbo", "usp_OrdersInRegion"));
        resolved[0].Origins.ShouldBeNull();

        resolved[1].Container.ShouldBe(new SqlDatasetFactContainer("DATA_PRODUCT", singleViewId));
        resolved[1].Origin.ShouldBe(new DiscoveryObjectOrigin("erp", "dbo", "orders"));
        resolved[1].Origins.ShouldBe([new DiscoveryObjectOrigin("erp", "dbo", "orders")]);

        resolved[2].Container.ShouldBe(new SqlDatasetFactContainer("DATA_PRODUCT", multiViewId));
        resolved[2].Origin.ShouldBeNull();
        resolved[2].Origins.ShouldBe([
            new DiscoveryObjectOrigin("billing", "rev", "invoices"),
            new DiscoveryObjectOrigin("crm", "sales", "customers")
        ]);

        // Both HTTP Utf8JsonWriter and MCP ToResponse serialize byte-for-byte identically.
        var toResponseJson = JsonSerializer.Serialize(SqlDatasetFacts.ToResponse(resolved, false));
        var writerJson = WriteFactsJson(resolved, false);
        writerJson.ShouldBe(toResponseJson);
    }

    [Fact]
    public async Task SemanticModel_EmitsDataProductContainerAndOrigin_AndOriginFailureIsNonFatal()
    {
        var semProductId = Guid.NewGuid();
        var semId = SemanticVirtualTables.IdentifierFor(Caller.Tenant, "orders");
        var products = new InMemoryDataProductRepository();
        var semProduct = new DataProduct(
            semProductId, Caller.Tenant, SemanticVirtualTables.Domain, "orders", DataProductKind.SemanticModel,
            "{}", "h-sem", [new TableIdentifier("analytics", "public", "orders")],
            [], new Sid("owner"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, new Sid("owner"));
        await products.CreateProductAsync(semProduct, new DataProductVersion(semProductId, 1, "h-sem", "{}", semProduct.CreatedBy, semProduct.Authority, DateTimeOffset.UnixEpoch));

        var semMeta = new TableMetadata
        {
            Identifier = semId,
            OwnerTenantId = Caller.Tenant.Value,
            CatalogTags = ["semantic_model"],
            Table = new Table
            {
                Id = semProductId,
                SchemaName = semId.Schema,
                TableName = "orders",
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                ObjectKind = DiscoveryObjectKind.SemanticModel,
                IsActive = true
            }
        };

        var visibility = new VisibilityStub(semMeta, Meta(new TableIdentifier("analytics", "public", "orders")));
        var protection = new StubProtectionProvider(single: new Dictionary<TableIdentifier, EffectiveProtection>
        {
            [semId] = ProtectionFor(ContainerKind.DataProduct, semProductId)
        });

        var resolved = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(semId)],
            new SqlDatasetFactsContext(ProtectionProvider: protection, ProductRepository: products),
            default);

        var entry = resolved.ShouldHaveSingleItem();
        entry.Container.ShouldBe(new SqlDatasetFactContainer("DATA_PRODUCT", semProductId));
        entry.Origin.ShouldBe(new DiscoveryObjectOrigin("analytics", "public", "orders"));
        entry.Origins.ShouldBeNull();

        WriteFactsJson(resolved, false).ShouldBe(JsonSerializer.Serialize(SqlDatasetFacts.ToResponse(resolved, false)));

        // Failing origin repository must never fail or suppress datasetFacts or container.
        var failingProducts = new ThrowingDataProductRepository();
        var softFallback = await SqlDatasetFacts.ResolveAsync(
            visibility,
            Caller,
            [Fact(semId)],
            new SqlDatasetFactsContext(ProtectionProvider: protection, ProductRepository: failingProducts),
            default);
        softFallback.ShouldHaveSingleItem().Container.ShouldBe(new SqlDatasetFactContainer("DATA_PRODUCT", semProductId));
        softFallback[0].Origin.ShouldBeNull();
    }

    private sealed class ThrowingDataProductRepository : IDataProductRepository
    {
        public Task<DataProduct?> GetProductAsync(TenantId tenant, string schema, string name, CancellationToken ct = default) =>
            throw new InvalidOperationException("origin-store-down");
        public Task<DataProduct?> GetProductByIdAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            throw new InvalidOperationException("origin-store-down");
        public Task<IReadOnlyList<DataProduct>> ListProductsAsync(TenantId tenant, string? afterKey, int limit, CancellationToken ct = default) =>
            throw new InvalidOperationException("origin-store-down");
        public Task<IReadOnlyList<DataProduct>> ListScheduledProductsAsync(DataProduct? after, int limit, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<ProductWriteOutcome> CreateProductAsync(DataProduct product, DataProductVersion firstRevision, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<ProductWriteOutcome> ReplaceProductAsync(DataProduct product, int expectedVersion, DataProductVersion? definitionRevision, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<DataProductVersion>> GetProductVersionsAsync(TenantId tenant, Guid productId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
