namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Application.State;
using Autheris.Application.State.Caching.TableCache;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Options.TableCache;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Caching.TableCache;
using Autheris.Infrastructure.Connectors;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

public sealed partial class WebSqlDatasetFactsContainerAndOriginTests
{
    private static TableMetadata MakeBaseMeta(TableIdentifier id)
    {
        var guid = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = id,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = guid,
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                SourceType = "PostgreSQL",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns = [new TableColumn { TableId = guid, ColumnName = "id", DataType = "varchar" }]
        };
    }

    /// <summary>Answers the origin probe (base tables outside the product domain) as a non-authoritative batch.</summary>
    private sealed class NonAuthoritativeOriginProbeVisibility(ICatalogVisibilityService inner) : ICatalogVisibilityService
    {
        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            inner.GetVisibleAsync(caller, contract, ct);

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
            inner.FindVisibleAsync(caller, table, ct);

        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            inner.FilterVisibleAsync(caller, candidates, ct);

        public ValueTask<CatalogVisibleBatch> FindVisibleManyAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            candidates.Any(static c => ProductSource.IsProductSource(c.Domain))
                ? inner.FindVisibleManyAsync(caller, candidates, ct)
                : ValueTask.FromResult(new CatalogVisibleBatch(false, new Dictionary<TableIdentifier, CatalogVisibleRow>()));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_ViewProductQueries_ExposeDataProductContainerAndOrigins()
    {
        await RunViewProductQueriesAsync(
            baseVisible: true,
            nonAuthoritativeOriginProbe: false,
            single =>
            {
                single.GetProperty("origin").GetProperty("domain").GetString().ShouldBe("erp");
                single.GetProperty("origin").GetProperty("schema").GetString().ShouldBe("dbo");
                single.GetProperty("origin").GetProperty("name").GetString().ShouldBe("orders");
                single.GetProperty("origins").GetArrayLength().ShouldBe(1);
            },
            multi =>
            {
                multi.TryGetProperty("origin", out _).ShouldBeFalse();
                var origins = multi.GetProperty("origins");
                origins.GetArrayLength().ShouldBe(2);
                origins[0].GetProperty("domain").GetString().ShouldBe("billing");
                origins[1].GetProperty("domain").GetString().ShouldBe("crm");
            });
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_ViewProductOverInvisibleBase_OmitsOrigins()
    {
        await RunViewProductQueriesAsync(
            baseVisible: false,
            nonAuthoritativeOriginProbe: false,
            AssertNoOrigins,
            AssertNoOrigins);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_VisibilityBatchNotAuthoritative_OmitsOrigins()
    {
        await RunViewProductQueriesAsync(
            baseVisible: true,
            nonAuthoritativeOriginProbe: true,
            AssertNoOrigins,
            AssertNoOrigins);
    }

    private static void AssertNoOrigins(JsonElement entry)
    {
        entry.TryGetProperty("origin", out _).ShouldBeFalse();
        entry.TryGetProperty("origins", out _).ShouldBeFalse();
    }

    private async Task RunViewProductQueriesAsync(
        bool baseVisible,
        bool nonAuthoritativeOriginProbe,
        Action<JsonElement> assertSingle,
        Action<JsonElement> assertMulti)
    {
        var singleProductId = Guid.NewGuid();
        var multiProductId = Guid.NewGuid();
        var singleDef = "SELECT id, region FROM erp.dbo.orders";
        var singleHash = ProductDefinitions.Hash(singleDef);
        var singleProduct = new DataProduct(
            singleProductId, TenantA, "sales", "v_orders", DataProductKind.View,
            singleDef, singleHash, [new TableIdentifier("erp", "dbo", "orders")],
            [
                new DataProductColumn("id", "int", ProductColumnClass.NonPii, [], null, null),
                new DataProductColumn("region", "varchar", ProductColumnClass.NonPii, [], null, null)
            ],
            OwnerGroupSid, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, OwnerGroupSid, Visibility: CatalogVisibilityMode.Open);
        var multiDef = "SELECT id FROM billing.rev.invoices JOIN crm.sales.customers ON 1=1";
        var multiHash = ProductDefinitions.Hash(multiDef);
        var multiProduct = new DataProduct(
            multiProductId, TenantA, "finance", "v_billing", DataProductKind.View,
            multiDef, multiHash,
            [new TableIdentifier("billing", "rev", "invoices"), new TableIdentifier("crm", "sales", "customers")],
            [new DataProductColumn("id", "int", ProductColumnClass.NonPii, [], null, null)],
            OwnerGroupSid, ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Active,
            null, LoadSettings.Default, ProductLimits.Default, null, OwnerGroupSid, Visibility: CatalogVisibilityMode.Open);

        var products = new InMemoryDataProductRepository();
        await products.CreateProductAsync(singleProduct, new DataProductVersion(singleProductId, 1, singleHash, singleProduct.Definition, OwnerGroupSid, singleProduct.Authority, FixedNow));
        await products.CreateProductAsync(multiProduct, new DataProductVersion(multiProductId, 1, multiHash, multiProduct.Definition, OwnerGroupSid, multiProduct.Authority, FixedNow));

        var singleMeta = ProductCatalogProjector.Project(singleProduct, FixedNow, FixedNow);
        var multiMeta = ProductCatalogProjector.Project(multiProduct, FixedNow, FixedNow);
        var baseMetas = new[]
        {
            MakeBaseMeta(new TableIdentifier("erp", "dbo", "orders")),
            MakeBaseMeta(new TableIdentifier("billing", "rev", "invoices")),
            MakeBaseMeta(new TableIdentifier("crm", "sales", "customers"))
        };
        var tableList = new List<TableMetadata> { singleMeta, multiMeta };
        var consentList = new List<Consent>
        {
            AllowConsent(singleMeta, singleProductId, ["id", "region"]),
            AllowConsent(multiMeta, multiProductId, ["id"])
        };
        if (baseVisible)
        {
            foreach (var b in baseMetas)
            {
                tableList.Add(b);
                consentList.Add(AllowConsent(b, b.Table.Id, ["id"]));
            }
        }

        var tables = new InMemoryTableMetadataRepository(tableList.ToArray());
        var consents = new InMemoryConsentRepository(consentList.ToArray());

        var time = new FakeTimeProvider(FixedNow);
        var cacheCatalog = new TableCacheCatalog();
        using var cacheStore = new InMemoryTableCacheStore(Options.Create(new TableCacheOptions()), null, cacheCatalog);
        var loader = new ProductLoadService(products, new StaticProductQueryRunner(), cacheStore, cacheCatalog, new StubClusterStateProvider(time), new AuditWriter(new InMemoryAuditLogRepository(), NullLogger<AuditWriter>.Instance), time);
        await loader.LoadAsync(singleProduct);
        await loader.LoadAsync(multiProduct);

        var gwOpts = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["erp"] },
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "erp",
                CrossSource = new CrossSourceOptions { Enabled = true, AllowedTransports = ["WebSql", "Mcp"] }
            },
            DuckDbOlap = new DuckDbOlapOptions { Enabled = true, MaxMemory = "128MB", MaxTempDirectorySize = "0B" },
            Mcp = new McpOptions { Enabled = true }
        };

        var notifier = new NoopChangeNotifier();
        var domains = new InMemoryDomainRepo();
        using var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings()), notifier, time);
        using var protection = new ProtectionSnapshotProvider(tables, domains, epochs, new StaticCatalogVersionProvider(), Options.Create(new GovernanceCacheSettings()), notifier, time, products);
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var optsWrap = Options.Create(gwOpts);
        var typed = GovernedTestSupport.TypedPolicies(optsWrap);
        var pdp = new AccessDecisionPoint(optsWrap, resolution, consents, new NullConsentCacheService(), typedPolicies: typed, protectionProvider: protection, productRepository: products);
        ICatalogVisibilityService visibility = new CatalogVisibilityService(tables, consents, optsWrap, protectionProvider: protection);
        if (nonAuthoritativeOriginProbe)
        {
            visibility = new NonAuthoritativeOriginProbeVisibility(visibility);
        }


        var staging = new FederatedStagingService(
            new InMemoryConnectorRegistry(),
            StubColumnMaskingProvider.Null,
            new InMemoryAuditLogRepository(),
            optsWrap,
            NullLogger<FederatedStagingService>.Instance,
            transportGate: AllowAllTransportGate.Instance,
            productRouter: new ProductResultRouter(products, loader, cacheCatalog),
            productCache: cacheStore);
        var federated = new FederatedDuckDbExecutionService(
            optsWrap,
            new InMemoryAuditLogRepository(),
            new CrossSourceQueryRouter(tables, gwOpts.WebSql.CrossSource, gwOpts),
            new CrossSourcePlanner(FastSqlEngine.Default),
            staging,
            new DuckDbOlapEngine(gwOpts.DuckDbOlap, NullLogger<DuckDbOlapEngine>.Instance),
            sqlEngine: FastSqlEngine.Default,
            consentResolution: resolution,
            consentRepository: consents,
            typedPolicies: typed,
            transportGate: AllowAllTransportGate.Instance,
            accessDecisionPoint: pdp);
        var sqlService = new GovernedSqlExecutionService(
            optsWrap,
            new AuditWriter(new InMemoryAuditLogRepository(), NullLogger<AuditWriter>.Instance),
            GovernedTestSupport.Guard,
            new GovernedSqlRewriteDependencies(resolution, tables, null, consents, FastSqlEngine.Default, GovernedTestSupport.PolicyFactory(tables, optsWrap), AccessDecisionPoint: pdp),
            new GovernedSqlExecutionDependencies(new TabularConnectionFactory([], [])),
            federatedExecution: new Lazy<IFederatedQueryExecutionService>(() => federated));

        var singleReq = JsonSerializer.Serialize(new
        {
            sql = $"SELECT id, region FROM {singleMeta.Identifier} ORDER BY id",
            datasetFacts = true
        });
        var (s1, singleHttpDoc) = await InvokeHttpWebSqlAsync(singleReq, sqlService, gwOpts, MakeCaller(), visibility, protection, tables, productRepository: products);
        s1.ShouldBe(StatusCodes.Status200OK, singleHttpDoc.RootElement.GetRawText());
        using (singleHttpDoc)
        using (var singleMcpDoc = await InvokeMcpQuerySqlAsync(singleReq, sqlService, gwOpts, visibility, protection, tables, productRepository: products))
        {
            var httpFacts = singleHttpDoc.RootElement.GetProperty("datasetFacts");
            singleMcpDoc.RootElement.GetProperty("datasetFacts").GetRawText().ShouldBe(httpFacts.GetRawText());
            var entry = httpFacts.GetProperty("tables")[0];
            entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DATA_PRODUCT");
            entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(singleProductId);
            assertSingle(entry);
        }

        var multiReq = JsonSerializer.Serialize(new
        {
            sql = $"SELECT id FROM {multiMeta.Identifier} ORDER BY id",
            datasetFacts = true
        });
        var (s2, multiHttpDoc) = await InvokeHttpWebSqlAsync(multiReq, sqlService, gwOpts, MakeCaller(), visibility, protection, tables, productRepository: products);
        s2.ShouldBe(StatusCodes.Status200OK, multiHttpDoc.RootElement.GetRawText());
        using (multiHttpDoc)
        using (var multiMcpDoc = await InvokeMcpQuerySqlAsync(multiReq, sqlService, gwOpts, visibility, protection, tables, productRepository: products))
        {
            var httpFacts = multiHttpDoc.RootElement.GetProperty("datasetFacts");
            multiMcpDoc.RootElement.GetProperty("datasetFacts").GetRawText().ShouldBe(httpFacts.GetRawText());
            var entry = httpFacts.GetProperty("tables")[0];
            entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DATA_PRODUCT");
            entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(multiProductId);
            assertMulti(entry);
        }
    }
}
