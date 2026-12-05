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
    private static readonly TenantId TenantA = new("tenant-alpha");
    private static readonly Sid CallerSid = new("S-1-5-21-900-100-42");
    private static readonly Sid OwnerGroupSid = new("S-1-5-21-900-100-512");
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static ClaimsPrincipal MakeCaller(string sid = "S-1-5-21-900-100-42") =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim("sub", sid),
            new Claim("tid", TenantA.Value),
            new Claim("tenant_id", TenantA.Value),
            new Claim(ClaimTypes.Role, "Analyst"),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)
        ], "TestAuth")));

    private static McpSessionContext MakeMcpSession(string sid = "S-1-5-21-900-100-42") =>
        new("s-facts", sid, TenantA.Value, FixedNow, FixedNow.AddHours(1), UserSid: sid, Roles: ["Analyst"], GroupSids: []);

    private static async Task<(int StatusCode, JsonDocument Body)> InvokeHttpWebSqlAsync(
        string requestJson,
        IGovernedSqlExecutionService sqlService,
        GatewayOptions gatewayOptions,
        ClaimsPrincipal user,
        ICatalogVisibilityService visibility,
        IProtectionSnapshotProvider protectionProvider,
        ITableMetadataRepository metadataRepo,
        IProcedureExecutionService? procedureService = null,
        IProcedureCatalog? procedureCatalog = null,
        IProcedureRegistry? procedureRegistry = null,
        IDataProductRepository? productRepository = null,
        ISemanticCatalogService? semanticCatalog = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(visibility);
        services.AddSingleton(protectionProvider);
        services.AddSingleton(metadataRepo);
        if (procedureService is not null) services.AddSingleton(procedureService);
        if (procedureCatalog is not null) services.AddSingleton(procedureCatalog);
        if (procedureRegistry is not null) services.AddSingleton(procedureRegistry);
        if (productRepository is not null) services.AddSingleton(productRepository);
        if (semanticCatalog is not null) services.AddSingleton(semanticCatalog);

        var sp = services.BuildServiceProvider();
        var ctx = new DefaultHttpContext
        {
            RequestServices = sp,
            User = user
        };
        ctx.Items["TenantId"] = TenantA;
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.ContentType = "application/json";
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(requestJson));
        ctx.Response.Body = new MemoryStream();

        await WebSqlEndpoints.HandleWebSqlRequest(ctx, sqlService, Options.Create(gatewayOptions), NullLoggerFactory.Instance);
        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body, Encoding.UTF8);
        var text = await reader.ReadToEndAsync();
        return (ctx.Response.StatusCode, JsonDocument.Parse(text));
    }

    private static async Task<JsonDocument> InvokeMcpQuerySqlAsync(
        string requestJson,
        IGovernedSqlExecutionService sqlService,
        GatewayOptions gatewayOptions,
        ICatalogVisibilityService visibility,
        IProtectionSnapshotProvider protectionProvider,
        ITableMetadataRepository metadataRepo,
        IProcedureExecutionService? procedureService = null,
        IProcedureCatalog? procedureCatalog = null,
        IProcedureRegistry? procedureRegistry = null,
        IDataProductRepository? productRepository = null,
        ISemanticCatalogService? semanticCatalog = null)
    {
        var handler = new McpToolExecutionHandler(
            sqlService,
            new UnusedDataQueryService(),
            new StubCatalogDiscoveryService(),
            new UnusedApiDispatcherService(),
            new InMemoryLineageGraphStore(),
            metadataRepo,
            semanticCatalog: semanticCatalog,
            gatewayOptions: Options.Create(gatewayOptions),
            procedureCatalog: procedureCatalog,
            procedureExecutionService: procedureService,
            catalogVisibility: visibility,
            protectionProvider: protectionProvider,
            procedureRegistry: procedureRegistry,
            productRepository: productRepository);

        var tool = new McpToolDefinition(McpDatasetTools.QuerySql, "Run governed SQL", "{}", McpDatasetTools.QuerySql);
        var raw = await handler.ExecuteToolAsync(tool, requestJson, MakeMcpSession());
        return JsonDocument.Parse(raw);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_DomainAssignedAndUnassignedTables_ReportContainerAndMatchExactly()
    {
        var ordersId = new TableIdentifier("salesdb", "public", "orders");
        var notesId = new TableIdentifier("salesdb", "public", "notes");
        var ordersTableGuid = Guid.NewGuid();
        var notesTableGuid = Guid.NewGuid();

        var ordersMeta = new TableMetadata
        {
            Identifier = ordersId,
            OwnerTenantId = TenantA.Value,
            CatalogTags = ["certified"],
            Table = new Table
            {
                Id = ordersTableGuid,
                SourceName = "salesdb",
                SchemaName = "public",
                TableName = "orders",
                SourceType = "SqlServer",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { TableId = ordersTableGuid, ColumnName = "id", DataType = "int" },
                new TableColumn { TableId = ordersTableGuid, ColumnName = "region", DataType = "varchar" },
                new TableColumn { TableId = ordersTableGuid, ColumnName = "tenant_id", DataType = "varchar" }
            ]
        };
        var notesMeta = new TableMetadata
        {
            Identifier = notesId,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = notesTableGuid,
                SourceName = "salesdb",
                SchemaName = "public",
                TableName = "notes",
                SourceType = "SqlServer",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { TableId = notesTableGuid, ColumnName = "order_id", DataType = "int" },
                new TableColumn { TableId = notesTableGuid, ColumnName = "note", DataType = "varchar" },
                new TableColumn { TableId = notesTableGuid, ColumnName = "tenant_id", DataType = "varchar" }
            ]
        };

        var tables = new InMemoryTableMetadataRepository([ordersMeta, notesMeta]);
        var consents = new InMemoryConsentRepository(
        [
            AllowConsent(ordersMeta, ordersTableGuid, ["id", "region", "tenant_id"], new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = "\"EU\"" }),
            AllowConsent(notesMeta, notesTableGuid, ["order_id", "note", "tenant_id"])
        ]);

        var domains = new InMemoryDomainRepo();
        var salesDomain = new GovernanceDomain(Guid.NewGuid(), TenantA, "sales-domain", null, null, null, ProtectionClass.Internal, CatalogVisibilityMode.OnRequest, false, 1, FixedNow, FixedNow);
        await domains.UpsertAsync(salesDomain, 0, CallerSid);
        await domains.AssignTablesAsync(TenantA, salesDomain.Id, [ordersTableGuid], CallerSid);

        var gwOpts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "salesdb", AllowedDataSources = ["salesdb"] },
            Mcp = new McpOptions { Enabled = true },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["salesdb"] = new() { Provider = "SqlServer", ConnectionString = "Server=localhost;Database=salesdb;" }
                }
            }
        };

        var time = new FakeTimeProvider(FixedNow);
        var notifier = new NoopChangeNotifier();
        using var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings()), notifier, time);
        using var protection = new ProtectionSnapshotProvider(tables, domains, epochs, new StaticCatalogVersionProvider(), Options.Create(new GovernanceCacheSettings()), notifier, time);
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var optsWrap = Options.Create(gwOpts);
        var typed = GovernedTestSupport.TypedPolicies(optsWrap);
        var logs = new List<string>();
        var pdp = new AccessDecisionPoint(optsWrap, resolution, consents, new NullConsentCacheService(), typedPolicies: typed, protectionProvider: protection);
        var visibility = new CatalogVisibilityService(tables, consents, optsWrap, protectionProvider: protection);

        var rowsConn = new TabularConnectionFactory(
            ["id", "note"],
            [new object?[] { 1, "secret-row-marker" }]);
        var sqlService = GovernedSqlExecutionServiceFactory.Create(
            optsWrap,
            new InMemoryAuditLogRepository(),
            GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: tables,
            connectionFactory: rowsConn,
            consentRepository: consents,
            sqlEngine: FastSqlEngine.Default,
            policyFactory: GovernedTestSupport.PolicyFactory(tables, optsWrap),
            typedPolicies: typed,
            accessDecisionPoint: pdp,
            logger: new ListLogger<GovernedSqlExecutionService>(logs));

        var body = JsonSerializer.Serialize(new
        {
            sql = "SELECT o.id, n.note FROM salesdb.public.orders o JOIN salesdb.public.notes n ON n.order_id = o.id WHERE o.region <> @marker",
            parameters = new Dictionary<string, object?> { ["marker"] = "SENSITIVE_PARAM_MARKER" },
            datasetFacts = true
        });

        var (status, httpDoc) = await InvokeHttpWebSqlAsync(body, sqlService, gwOpts, MakeCaller(), visibility, protection, tables);
        status.ShouldBe(StatusCodes.Status200OK, $"{httpDoc.RootElement.GetRawText()} logs=[{string.Join(" | ", logs)}]");
        using (httpDoc)
        using (var mcpDoc = await InvokeMcpQuerySqlAsync(body, sqlService, gwOpts, visibility, protection, tables))
        {
            var httpFacts = httpDoc.RootElement.GetProperty("datasetFacts");
            var mcpFacts = mcpDoc.RootElement.GetProperty("datasetFacts");
            mcpFacts.GetRawText().ShouldBe(httpFacts.GetRawText());

            var factsRaw = httpFacts.GetRawText();
            factsRaw.ShouldNotContain("SENSITIVE_PARAM_MARKER");
            factsRaw.ShouldNotContain("secret-row-marker");
            factsRaw.ShouldNotContain("EU");

            var entries = httpFacts.GetProperty("tables").EnumerateArray().ToDictionary(t => t.GetProperty("dataset").GetString()!);
            var ordersFact = entries["salesdb.public.orders"];
            ordersFact.GetProperty("rowFilterApplied").GetBoolean().ShouldBeTrue();
            ordersFact.GetProperty("container").GetProperty("kind").GetString().ShouldBe("Domain");
            ordersFact.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(salesDomain.Id);

            var notesFact = entries["salesdb.public.notes"];
            notesFact.GetProperty("rowFilterApplied").GetBoolean().ShouldBeFalse();
            notesFact.TryGetProperty("container", out _).ShouldBeFalse();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_ProcedureProductCall_ExposesDataProductContainerAndOrigin()
    {
        var def = new ProcedureDefinition(
            "orders_in_region",
            "Orders in region",
            "dbo.usp_OrdersInRegion",
            ProcedureMode.Read,
            "erp",
            [new ProcedureParameter("region", "nvarchar(40)", typeof(string), IsRequired: true)],
            [],
            ProcedureRlsMode.SessionContext,
            "dbo.orders",
            ["order_id", "total"],
            [],
            30,
            ["order_id", "total"])
        {
            ProductSchema = "main",
            TenantId = TenantA.Value
        };

        var registry = new InMemoryProcedureRegistry();
        registry.Register(def);
        registry.MarkActive(def.Name, new ProcedureValidationResult(true, [], ["order_id", "total"], ["dbo.orders"], new Dictionary<string, string>()));

        var productId = Guid.NewGuid();
        var productObjectId = ProductSource.ObjectOf(TenantA, "main", "orders_in_region");
        var product = new DataProduct(
            productId,
            TenantA,
            "main",
            "orders_in_region",
            DataProductKind.Procedure,
            "erp.dbo.usp_OrdersInRegion",
            "hash-proc-1",
            [new TableIdentifier("erp", "dbo", "usp_OrdersInRegion")],
            [],
            OwnerGroupSid,
            ProductCreatorAuthority.DataProductAdmin,
            DataProductStatus.Active,
            null,
            LoadSettings.Default,
            ProductLimits.Default,
            null,
            OwnerGroupSid,
            Visibility: CatalogVisibilityMode.Open);

        var products = new InMemoryDataProductRepository();
        await products.CreateProductAsync(product, new DataProductVersion(productId, 1, product.DefinitionHash, product.Definition, OwnerGroupSid, product.Authority, FixedNow));

        var productMeta = ProductCatalogProjector.Project(product, loadedAt: null, FixedNow, def);
        productMeta = productMeta with { Table = productMeta.Table with { IsActive = true } };
        var tables = new InMemoryTableMetadataRepository([productMeta]);
        var consents = new InMemoryConsentRepository([AllowConsent(productMeta, productId, ["order_id", "total"])]);

        var gwOpts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions { Enabled = true },
            Mcp = new McpOptions { Enabled = true },
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } }
        };

        var time = new FakeTimeProvider(FixedNow);
        var notifier = new NoopChangeNotifier();
        var domains = new InMemoryDomainRepo();
        using var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings()), notifier, time);
        using var protection = new ProtectionSnapshotProvider(tables, domains, epochs, new StaticCatalogVersionProvider(), Options.Create(new GovernanceCacheSettings()), notifier, time, products);
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var pdp = new AccessDecisionPoint(Options.Create(gwOpts), resolution, consents, new NullConsentCacheService(), protectionProvider: protection, productRepository: products);
        var visibility = new CatalogVisibilityService(tables, consents, Options.Create(gwOpts), protectionProvider: protection);

        var procInvoker = new StaticProcedureInvoker(new RawProcedureResult(
            ["order_id", "total"],
            [new object?[] { 101, 420.50m }],
            false));
        var procService = new GovernedProcedureExecutionService(
            registry,
            procInvoker,
            Options.Create(gwOpts),
            new NullAuditLogRepository(),
            tables,
            consents,
            resolution,
            concurrencyGate: GrantAllReadConcurrencyGate.Instance,
            accessDecisionPoint: pdp,
            productRepository: products);
        var procCatalog = new ProcedureCatalog(registry, procService);

        var requestJson = JsonSerializer.Serialize(new
        {
            sql = "CALL orders_in_region(region => @region)",
            parameters = new Dictionary<string, object?> { ["region"] = "NorthSecretParam" },
            datasetFacts = true
        });

        var unusedSql = new UnusedSqlExecutionService();
        var (status, httpDoc) = await InvokeHttpWebSqlAsync(
            requestJson, unusedSql, gwOpts, MakeCaller(), visibility, protection, tables,
            procService, procCatalog, registry, products);
        status.ShouldBe(StatusCodes.Status200OK);

        using (httpDoc)
        using (var mcpDoc = await InvokeMcpQuerySqlAsync(
            requestJson, unusedSql, gwOpts, visibility, protection, tables,
            procService, procCatalog, registry, products))
        {
            var httpFacts = httpDoc.RootElement.GetProperty("datasetFacts");
            var mcpFacts = mcpDoc.RootElement.GetProperty("datasetFacts");
            mcpFacts.GetRawText().ShouldBe(httpFacts.GetRawText());

            var rawFacts = httpFacts.GetRawText();
            rawFacts.ShouldNotContain("NorthSecretParam");
            rawFacts.ShouldNotContain("420.5");

            var entry = httpFacts.GetProperty("tables")[0];
            entry.GetProperty("dataset").GetString().ShouldBe(productObjectId.ToString().ToLowerInvariant());
            entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DataProduct");
            entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(productId);
            entry.GetProperty("origin").GetProperty("domain").GetString().ShouldBe("erp");
            entry.GetProperty("origin").GetProperty("schema").GetString().ShouldBe("dbo");
            entry.GetProperty("origin").GetProperty("name").GetString().ShouldBe("usp_OrdersInRegion");
            entry.TryGetProperty("origins", out _).ShouldBeFalse();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_ViewProductQueries_ExposeDataProductContainerAndOrigins()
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
        var tables = new InMemoryTableMetadataRepository([singleMeta, multiMeta]);
        var consents = new InMemoryConsentRepository(
        [
            AllowConsent(singleMeta, singleProductId, ["id", "region"]),
            AllowConsent(multiMeta, multiProductId, ["id"])
        ]);

        var time = new FakeTimeProvider(FixedNow);
        var cacheCatalog = new TableCacheCatalog();
        using var cacheStore = new InMemoryTableCacheStore(Options.Create(new TableCacheOptions()), null, cacheCatalog);
        var loader = new ProductLoadService(products, new StaticProductQueryRunner(), cacheStore, cacheCatalog, new StubClusterStateProvider(time), new AuditWriter(new InMemoryAuditLogRepository(), NullLogger<AuditWriter>.Instance), time);
        await loader.LoadAsync(singleProduct);
        await loader.LoadAsync(multiProduct);

        var gwOpts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "erp",
                AllowedDataSources = ["erp"],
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
        var visibility = new CatalogVisibilityService(tables, consents, optsWrap, protectionProvider: protection);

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
            new CrossSourceQueryRouter(tables, gwOpts.WebSql.CrossSource, gwOpts.WebSql),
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
            entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DataProduct");
            entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(singleProductId);
            entry.GetProperty("origin").GetProperty("domain").GetString().ShouldBe("erp");
            entry.GetProperty("origin").GetProperty("schema").GetString().ShouldBe("dbo");
            entry.GetProperty("origin").GetProperty("name").GetString().ShouldBe("orders");
            entry.GetProperty("origins").GetArrayLength().ShouldBe(1);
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
            entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DataProduct");
            entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(multiProductId);
            entry.TryGetProperty("origin", out _).ShouldBeFalse();
            var origins = entry.GetProperty("origins");
            origins.GetArrayLength().ShouldBe(2);
            origins[0].GetProperty("domain").GetString().ShouldBe("billing");
            origins[1].GetProperty("domain").GetString().ShouldBe("crm");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlAndMcp_SemanticModelAndMetricsQueries_ExposeDataProductContainerOriginAndCacheHitFacts()
    {
        var baseId = new TableIdentifier("analytics", "public", "orders");
        var baseTableGuid = Guid.NewGuid();
        var baseMeta = new TableMetadata
        {
            Identifier = baseId,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = baseTableGuid,
                SourceName = "analytics",
                SchemaName = "public",
                TableName = "orders",
                SourceType = "PostgreSQL",
                DataSourceType = DataSourceType.Sql,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { TableId = baseTableGuid, ColumnName = "order_id", DataType = "varchar" },
                new TableColumn { TableId = baseTableGuid, ColumnName = "region", DataType = "varchar" },
                new TableColumn { TableId = baseTableGuid, ColumnName = "amount", DataType = "decimal" },
                new TableColumn { TableId = baseTableGuid, ColumnName = "status", DataType = "varchar" }
            ]
        };

        var modelProductId = Guid.NewGuid();
        var virtualModelId = SemanticVirtualTables.IdentifierFor(TenantA, "orders");
        var hiddenModelId = SemanticVirtualTables.IdentifierFor(TenantA, "secret_model");

        var modelProduct = new DataProduct(
            modelProductId, TenantA, SemanticVirtualTables.Domain, "orders", DataProductKind.SemanticModel,
            "{}", "h-sem-orders", [baseId], [], OwnerGroupSid, ProductCreatorAuthority.DataProductAdmin,
            DataProductStatus.Active, null, LoadSettings.Default, ProductLimits.Default, null, OwnerGroupSid,
            Visibility: CatalogVisibilityMode.Open);
        var products = new InMemoryDataProductRepository();
        await products.CreateProductAsync(modelProduct, new DataProductVersion(modelProductId, 1, "h-sem-orders", "{}", OwnerGroupSid, modelProduct.Authority, FixedNow));

        var virtualModelMeta = new TableMetadata
        {
            Identifier = virtualModelId,
            OwnerTenantId = TenantA.Value,
            CatalogTags = ["semantic_model"],
            Table = new Table
            {
                Id = modelProductId,
                SchemaName = virtualModelId.Schema,
                TableName = "orders",
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                ObjectKind = DiscoveryObjectKind.SemanticModel,
                IsActive = true,
                DiscoveryHidden = false
            }
        };
        var hiddenModelMeta = new TableMetadata
        {
            Identifier = hiddenModelId,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SchemaName = hiddenModelId.Schema,
                TableName = "secret_model",
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                ObjectKind = DiscoveryObjectKind.SemanticModel,
                IsActive = true,
                DiscoveryHidden = true
            }
        };

        var tables = new InMemoryTableMetadataRepository([baseMeta, virtualModelMeta, hiddenModelMeta]);
        var consents = new InMemoryConsentRepository(
        [
            AllowConsent(baseMeta, baseTableGuid, ["order_id", "region", "amount", "status"],
                new ConsentRowFilter { ColumnName = "status", Operator = "EQ", ValueType = "string", ValueJson = "\"EU_ONLY_SECRET_LITERAL\"" })
        ]);

        var gwOpts = new GatewayOptions
        {
            Tenancy = TenancyShape.Multi.Options(),
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics", AllowedDataSources = ["analytics"], ResultCacheMaxMegabytes = 16 },
            Mcp = new McpOptions { Enabled = true },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["analytics"] = new()
                    {
                        Provider = "PostgreSQL",
                        ConnectionString = "Host=localhost;Database=analytics;",
                        ResultCacheTtlSeconds = 60,
                        EnforcementMode = EnforcementMode.AutherisEnforced
                    }
                }
            }
        };
        var optsWrap = Options.Create(gwOpts);
        var monitor = new StaticOptionsMonitor<GatewayOptions>(gwOpts);
        var time = new FakeTimeProvider(FixedNow);
        var notifier = new NoopChangeNotifier();
        var domains = new InMemoryDomainRepo();
        using var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings()), notifier, time);
        using var protection = new ProtectionSnapshotProvider(tables, domains, epochs, new StaticCatalogVersionProvider(), Options.Create(new GovernanceCacheSettings()), notifier, time, products);
        var containerVis = new ContainerVisibilitySnapshotProvider(domains, new FakeCatalogGrantRepository(), consents, new FakeGovernanceCapabilities(), epochs, Options.Create(new GovernanceCacheSettings()), notifier, time, products);
        var visibility = new CatalogVisibilityService(tables, consents, optsWrap, protectionProvider: protection, containerVisibility: containerVis);

        var semanticCatalog = new InMemorySemanticCatalog(optsWrap);
        await semanticCatalog.RegisterManifestAsync(new DbtSemanticManifest(
            [
                new DbtSemanticModel("orders", "Orders cube", "analytics.public.orders",
                    [new DbtEntity("order_id", "primary")],
                    [new DbtMeasure("rev", "sum", "amount", null)],
                    [new DbtDimension("region", "categorical", null)]),
                new DbtSemanticModel("secret_model", "Hidden cube", "analytics.public.orders",
                    [new DbtEntity("order_id", "primary")],
                    [new DbtMeasure("hidden_m", "sum", "amount", null)],
                    [new DbtDimension("region", "categorical", null)])
            ],
            [new DbtMetric("total_revenue", "simple", null, "Total Revenue", null, null, ["region"], ["rev"], new Dictionary<string, string> { ["model"] = "orders" })],
            "1.12"), TenantA);

        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var pdp = new AccessDecisionPoint(optsWrap, resolution, consents, new NullConsentCacheService(), protectionProvider: protection, productRepository: products);
        using var resultCache = new WebSqlResultCache(monitor, epochs, new Autheris.Tests.Unit.Sql.ResultCache.FakeEpochService(), time);
        var backend = new StaticSemanticBackend(
        [
            new AggregationGroupRow(new Dictionary<string, object?> { ["region"] = "EU" }, 10, new Dictionary<string, object?> { ["rev"] = 999m, ["total_revenue"] = 999m })
        ]);
        var metricService = new SemanticMetricQueryService(
            semanticCatalog,
            new UnusedAggService(),
            tables,
            new InMemoryAuditLogRepository(),
            pdp,
            consentRepository: consents,
            gatewayOptions: optsWrap,
            backends: [backend],
            resultCache: resultCache,
            gatewayOptionsMonitor: monitor,
            protectionProvider: protection);
        var semanticWebSql = new SemanticWebSqlExecutionService(semanticCatalog, metricService, optsWrap);

        var rewriteDeps = new GovernedSqlRewriteDependencies(resolution, tables, null, consents, FastSqlEngine.Default, GovernedTestSupport.PolicyFactory(tables, optsWrap), AccessDecisionPoint: pdp);
        var execDeps = new GovernedSqlExecutionDependencies(new TabularConnectionFactory([], []));
        var sqlService = new GovernedSqlExecutionService(
            optsWrap,
            new AuditWriter(new InMemoryAuditLogRepository(), NullLogger<AuditWriter>.Instance),
            GovernedTestSupport.Guard,
            rewriteDeps,
            execDeps,
            semanticWebSql: new Lazy<ISemanticWebSqlExecutionService>(() => semanticWebSql));

        int callsBeforeSecondHttp = 0;
        foreach (var tableRef in new[] { "semantic.orders", "semantic.metrics" })
        {
            var body = JsonSerializer.Serialize(new
            {
                sql = $"SELECT region, total_revenue FROM {tableRef} GROUP BY region",
                view = new { totalCount = true },
                datasetFacts = true
            });

            if (tableRef == "semantic.metrics")
            {
                callsBeforeSecondHttp = backend.CallCount;
            }

            var (status, httpDoc) = await InvokeHttpWebSqlAsync(
                body, sqlService, gwOpts, MakeCaller(), visibility, protection, tables,
                productRepository: products, semanticCatalog: semanticCatalog);
            status.ShouldBe(StatusCodes.Status200OK, httpDoc.RootElement.GetRawText());

            if (tableRef == "semantic.metrics")
            {
                // HTTP totalCount bypasses ResultCache (1 count call), while the data query hits the cache populated by semantic.orders (+0 calls).
                backend.CallCount.ShouldBe(callsBeforeSecondHttp + 1);
            }

            using (httpDoc)
            using (var mcpDoc = await InvokeMcpQuerySqlAsync(
                body, sqlService, gwOpts, visibility, protection, tables,
                productRepository: products, semanticCatalog: semanticCatalog))
            {
                var httpFacts = httpDoc.RootElement.GetProperty("datasetFacts");
                var mcpFacts = mcpDoc.RootElement.GetProperty("datasetFacts");
                mcpFacts.GetRawText().ShouldBe(httpFacts.GetRawText());

                var raw = httpFacts.GetRawText();
                raw.ShouldNotContain("EU_ONLY_SECRET_LITERAL");
                raw.ShouldNotContain("secret_model");
                raw.ShouldNotContain("999");

                var entry = httpFacts.GetProperty("tables").EnumerateArray().Single();
                entry.GetProperty("dataset").GetString().ShouldBe(virtualModelId.ToString());
                entry.GetProperty("rowFilterApplied").GetBoolean().ShouldBeTrue();
                entry.GetProperty("container").GetProperty("kind").GetString().ShouldBe("DataProduct");
                entry.GetProperty("container").GetProperty("id").GetGuid().ShouldBe(modelProductId);
                entry.GetProperty("origin").GetProperty("domain").GetString().ShouldBe("analytics");
                entry.GetProperty("origin").GetProperty("schema").GetString().ShouldBe("public");
                entry.GetProperty("origin").GetProperty("name").GetString().ShouldBe("orders");
            }
        }
    }

}
