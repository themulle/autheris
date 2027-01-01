namespace Autheris.Tests.Unit.Catalog;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class ExternalCatalogSemanticCubeTests
{
    private static readonly Sid ProductOwnerGroup = new("S-1-5-21-900-100-512");
    private static readonly Sid CallerSid = new("S-1-5-21-900-100-42");
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static ClaimsPrincipal MakeUserCaller() =>
        DiscoveryTestBuilder.User(CallerSid.Value, ["Analyst"]);

    private static ClaimsPrincipal MakeAppCaller() =>
        ExternalCatalogTestHarness.BuildAppPrincipal("catalog-sync-app", ExternalApiPermissions.CatalogRead);

    private static TableMetadata MakeBaseTable(string schema, string name, params (string Col, string Type)[] cols)
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier("analytics", schema, name),
            Table = new Table
            {
                Id = id,
                SourceType = "PostgreSQL",
                SourceName = "analytics",
                SchemaName = schema,
                TableName = name,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = DiscoveryObjectKind.Table,
                IsActive = true
            },
            Columns = cols.Select(c => new TableColumn { TableId = id, ColumnName = c.Col, DataType = c.Type }).ToList()
        };
    }

    private static TableMetadata MakeDatabricksMetricView()
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier("dbx", "analytics", "revenue_mv"),
            Table = new Table
            {
                Id = id,
                SourceType = "Databricks",
                SourceName = "dbx",
                SchemaName = "analytics",
                TableName = "revenue_mv",
                DataSourceType = DataSourceType.Sql,
                ObjectKind = DiscoveryObjectKind.MetricView,
                IsActive = true,
                Description = "Databricks revenue metric view",
                SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["grain"] = "month",
                    ["base_objects"] = "dbx.raw.fact_sales"
                }
            },
            Columns =
            [
                new TableColumn
                {
                    TableId = id,
                    ColumnName = "order_month",
                    DataType = "date",
                    Role = MetricViewColumnRole.Dimension,
                    Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["kind"] = "time",
                        ["label"] = "Order Month",
                        ["granularity"] = "month",
                        ["granularities"] = "[\"day\",\"month\",\"year\"]",
                        ["hierarchy"] = "calendar",
                        ["level"] = "2"
                    }
                },
                new TableColumn
                {
                    TableId = id,
                    ColumnName = "fiscal_year",
                    DataType = "int",
                    Role = MetricViewColumnRole.Dimension,
                    Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["kind"] = "categorical",
                        ["label"] = "Fiscal Year",
                        ["hierarchy"] = "calendar",
                        ["level"] = "1"
                    }
                },
                new TableColumn
                {
                    TableId = id,
                    ColumnName = "mv_revenue",
                    DataType = "decimal(18,2)",
                    Role = MetricViewColumnRole.Measure,
                    Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["kind"] = "simple",
                        ["label"] = "MV Revenue",
                        ["short_label"] = "MV Rev",
                        ["aggregation"] = "sum",
                        ["column"] = "gross_amt",
                        ["unit"] = "USD",
                        ["group"] = "Executive/Revenue",
                        ["filter_text"] = "Completed invoices only",
                        ["format"] = "{\"type\":\"currency\",\"currency_code\":\"USD\",\"decimal_places\":2}"
                    }
                }
            ]
        };
    }

    private static string BuildDbtManifestJson() =>
        JsonSerializer.Serialize(new
        {
            version = "1.12",
            semantic_models = new object[]
            {
                new
                {
                    name = "orders",
                    label = "Customer Orders",
                    description = "Orders semantic model",
                    node_relation = new { relation_name = "analytics.public.orders" },
                    defaults = new { agg_time_dimension = "order_date" },
                    meta = new Dictionary<string, object>
                    {
                        ["product_owner"] = ProductOwnerGroup.Value,
                        ["visibility"] = "public"
                    },
                    entities = new object[]
                    {
                        new { name = "order_id", type = "primary", label = "Order ID" },
                        new { name = "customer_id", type = "foreign", label = "Customer ID" }
                    },
                    measures = new object[]
                    {
                        new
                        {
                            name = "order_amount",
                            agg = "sum",
                            expr = "amount",
                            label = "Order Amount",
                            meta = new Dictionary<string, object>
                            {
                                ["unit"] = "EUR",
                                ["group"] = "Finance/Revenue",
                                ["format"] = new { type = "currency", currency_code = "EUR", decimal_places = 2, abbreviation = "auto" }
                            }
                        }
                    },
                    dimensions = new object[]
                    {
                        new
                        {
                            name = "order_date",
                            type = "time",
                            label = "Order Date",
                            type_params = new { time_granularity = "day" },
                            meta = new Dictionary<string, object>
                            {
                                ["granularities"] = new[] { "day", "week", "month" },
                                ["hierarchy"] = "fiscal",
                                ["level"] = 2,
                                ["synonyms"] = new[] { "sale_date" }
                            }
                        },
                        new
                        {
                            name = "fiscal_year",
                            type = "categorical",
                            label = "Fiscal Year",
                            meta = new Dictionary<string, object>
                            {
                                ["hierarchy"] = "fiscal",
                                ["level"] = 1
                            }
                        },
                        new { name = "region", type = "categorical", label = "Region" }
                    }
                },
                new
                {
                    name = "customers",
                    label = "Customers",
                    description = "Customer master model",
                    node_relation = new { relation_name = "analytics.public.customers" },
                    meta = new Dictionary<string, object>
                    {
                        ["product_owner"] = ProductOwnerGroup.Value,
                        ["visibility"] = "public"
                    },
                    entities = new object[] { new { name = "customer_id", type = "primary", label = "Customer ID" } },
                    measures = Array.Empty<object>(),
                    dimensions = new object[]
                    {
                        new { name = "customer_segment", type = "categorical", label = "Segment" }
                    }
                },
                new
                {
                    name = "order_items",
                    label = "Order Items",
                    description = "Line items (1:N child of orders -> fan-out excluded from orders metrics)",
                    node_relation = new { relation_name = "analytics.public.order_items" },
                    meta = new Dictionary<string, object>
                    {
                        ["product_owner"] = ProductOwnerGroup.Value,
                        ["visibility"] = "public"
                    },
                    entities = new object[]
                    {
                        new { name = "item_id", type = "primary" },
                        new { name = "order_id", type = "foreign" }
                    },
                    measures = Array.Empty<object>(),
                    dimensions = new object[] { new { name = "sku", type = "categorical", label = "SKU" } }
                },
                new
                {
                    name = "secret_model",
                    description = "Model without owner -> fails closed",
                    node_relation = new { relation_name = "analytics.public.orders" },
                    entities = new object[] { new { name = "order_id", type = "primary" } },
                    measures = new object[] { new { name = "hidden_amount", agg = "sum", expr = "amount" } },
                    dimensions = new object[] { new { name = "region", type = "categorical" } }
                }
            },
            metrics = new object[]
            {
                new
                {
                    name = "gross_revenue",
                    type = "simple",
                    label = "Gross Revenue",
                    description = "Total order value",
                    filter = "status = 'secret_filter'",
                    type_params = new { measure = "order_amount" },
                    meta = new Dictionary<string, object>
                    {
                        ["short_label"] = "Gross Rev",
                        ["group"] = "Finance/Revenue",
                        ["unit"] = "EUR",
                        ["format"] = new { type = "currency", currency_code = "EUR", decimal_places = 2, abbreviation = "auto" },
                        ["filter_text"] = "Excludes cancelled orders",
                        ["synonyms"] = new[] { "revenue", "sales" }
                    }
                },
                new
                {
                    name = "orders_cnt_112",
                    type = "simple",
                    label = "Order Count (dbt 1.12)",
                    type_params = new
                    {
                        metric_aggregation_params = new
                        {
                            semantic_model = "orders",
                            agg = "count",
                            expr = "order_id"
                        }
                    }
                },
                new
                {
                    name = "avg_order_value",
                    type = "ratio",
                    label = "Average Order Value",
                    type_params = new
                    {
                        numerator = new { name = "gross_revenue" },
                        denominator = new { name = "orders_cnt_112" }
                    }
                },
                new
                {
                    name = "net_revenue",
                    type = "derived",
                    label = "Net Revenue",
                    type_params = new
                    {
                        expr = "gross_revenue * 0.9",
                        metrics = new object[] { new { name = "gross_revenue", alias = "gross_rev" } }
                    }
                }
            },
            saved_queries = new object[]
            {
                new
                {
                    name = "monthly_revenue_by_segment",
                    label = "Monthly Revenue by Segment",
                    description = "Tracks revenue per customer segment",
                    query_params = new
                    {
                        metrics = new[] { "gross_revenue", "avg_order_value" },
                        group_by = new[] { "customer_segment", "order_date__month" }
                    }
                }
            }
        });

    private static CatalogRig BuildRig(Autheris.Application.Policy.Pdp.IAccessDecisionPoint? decisionPoint = null, bool webSql = false)
    {
        var orders = MakeBaseTable("public", "orders", ("order_id", "varchar"), ("customer_id", "varchar"), ("amount", "decimal"), ("order_date", "date"), ("fiscal_year", "int"), ("region", "varchar"), ("status", "varchar"));
        var customers = MakeBaseTable("public", "customers", ("customer_id", "varchar"), ("customer_segment", "varchar"));
        var items = MakeBaseTable("public", "order_items", ("item_id", "varchar"), ("order_id", "varchar"), ("sku", "varchar"));
        var metricView = MakeDatabricksMetricView();

        var tables = new InMemoryTableMetadataRepository(orders, customers, items, metricView);
        var consents = new TestConsentRepository();
        consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = orders.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            ValidFrom = FixedNow.AddDays(-1),
            ValidTo = FixedNow.AddDays(30),
            ColumnRules = [new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear }],
            RowFilters = [new ConsentRowFilter { ColumnName = "status", Operator = "EQ", ValueType = "string", ValueJson = "\"tenant_rls_secret\"" }]
        }).GetAwaiter().GetResult();
        var domains = new TestDomainRepository();
        var openDomain = domains.UpsertAsync(
            new GovernanceDomain(Guid.NewGuid(), "open-analytics", null, null, null, ProtectionClass.Internal, CatalogVisibilityMode.Open, false, 1, FixedNow, FixedNow),
            expectedVersion: 0,
            ProductOwnerGroup).GetAwaiter().GetResult().Domain!;
        domains.AssignTablesAsync(openDomain.Id, [orders.Table.Id, customers.Table.Id, items.Table.Id, metricView.Table.Id], ProductOwnerGroup).GetAwaiter().GetResult();

        var products = new InMemoryDataProductRepository();
        var ownership = new FakeDiscoveryOwnershipRepository();
        var time = new FixedTimeProvider(FixedNow);
        var notifier = new NoopChangeNotifier();
        var gatewayOptions = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { Enabled = true },
            WebSql = new WebSqlOptions { Enabled = webSql }
        });

        var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }), notifier, time);
        var protectionProvider = new ProtectionSnapshotProvider(tables, domains, epochs, new StaticCatalogVersionProvider(), Options.Create(new GovernanceCacheSettings()), notifier, time, productRepository: products);
        var visibilityProvider = new ContainerVisibilitySnapshotProvider(domains, new FakeCatalogGrantRepository(), consents, new FakeGovernanceCapabilities(), epochs, Options.Create(new GovernanceCacheSettings()), notifier, time, products: products);
        var semanticCatalog = new InMemorySemanticCatalog(gatewayOptions);

        var ingestion = new DbtSemanticManifestIngestionService(
            semanticCatalog,
            NullLogger<DbtSemanticManifestIngestionService>.Instance,
            tableRepository: tables,
            gatewayOptions: gatewayOptions,
            consentRepository: consents,
            productRepository: products,
            ownershipRepository: ownership,
            timeProvider: time);

        var discovery = new DiscoveryService(
            tables,
            decisionPoint ?? FakeAccessDecisionPoint.DenyAll(),
            consents,
            new FakeDiscoveryApprovalRepository(),
            ownership,
            new FakeDiscoveryArtifactStore(),
            new FakeAuditWriter(),
            gatewayOptions,
            Options.Create(new CatalogDiscoveryOptions()),
            protectionProvider: protectionProvider,
            containerVisibility: visibilityProvider,
            semanticCatalog: semanticCatalog,
            productRepository: products,
            timeProvider: time);

        var externalReader = new ExternalCatalogReader(
            new Autheris.Tests.Unit.Governance.Classification.TestInMemoryClassificationStore(),
            tables,
            discovery,
            consents,
            ownership,
            new NoopWorkflowConfigRepo(),
            new NoopCatalogChangeStore(),
            gatewayOptions,
            timeProvider: time,
            protectionProvider: protectionProvider,
            containerVisibility: visibilityProvider,
            semanticCatalog: semanticCatalog,
            productRepository: products,
            environment: new Autheris.Tests.Common.TestHostEnvironment());

        var mcpCatalog = new McpDatasetCatalog(
            tables,
            consents,
            new NoopExecutionService(),
            new InMemoryAuditLogRepository(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            options: gatewayOptions,
            discoveryService: discovery);

        return new CatalogRig
        {
            Tables = tables,
            Consents = consents,
            SemanticCatalog = semanticCatalog,
            Products = products,
            Ingestion = ingestion,
            Discovery = discovery,
            ExternalReader = externalReader,
            McpCatalog = mcpCatalog,
            VisibilityProvider = visibilityProvider,
            ProtectionProvider = protectionProvider,
            Epochs = epochs
        };
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticModels_AsDataProducts_EnforceFailClosedOwner_AndExposeFullCubeAcrossCatalogDiscoveryAndMcp()
    {
        using var rig = BuildRig();
        var syncCaller = new Autheris.Application.Products.ProductCaller(new Sid("ci"), IsDataProductAdmin: false, ViaSyncPath: true);
        var manifest = await rig.Ingestion.ParseAndIngestAsync(BuildDbtManifestJson(), syncCaller);

        // Ownerless secret_model produces structured import diagnostic and NO public visibility.
        manifest.ImportDiagnostics.ShouldNotBeNull();
        manifest.ImportDiagnostics.ShouldContain(d =>
            d.Code == "OWNER_MISSING" &&
            string.Equals(d.ModelName, "secret_model", StringComparison.Ordinal));

        var ordersProduct = await rig.Products.GetProductAsync(SemanticVirtualTables.Domain, "orders");
        ordersProduct.ShouldNotBeNull();
        ordersProduct.Kind.ShouldBe(DataProductKind.SemanticModel);
        ordersProduct.OwnerGroupSid.ShouldBe(ProductOwnerGroup);
        ordersProduct.Visibility.ShouldBe(CatalogVisibilityMode.Open);
        ordersProduct.BaseObjects.ShouldContain(new TableIdentifier("analytics", "public", "orders"));

        var secretProduct = await rig.Products.GetProductAsync(SemanticVirtualTables.Domain, "secret_model");
        secretProduct.ShouldBeNull();

        var caller = MakeUserCaller();
        var semanticList = await rig.ExternalReader.ListObjectsAsync(caller, new ExternalCatalogListQuery(Kind: "SEMANTIC_MODEL"));
        semanticList.IsSuccess.ShouldBeTrue();
        var modelIds = semanticList.Value!.Items.Select(static i => i.ObjectId).ToList();
        modelIds.ShouldContain(SemanticVirtualTables.IdentifierFor("orders").ToString());
        modelIds.ShouldContain(SemanticVirtualTables.IdentifierFor("customers").ToString());
        modelIds.ShouldNotContain(SemanticVirtualTables.IdentifierFor("secret_model").ToString());

        // List endpoint returns compact cube summary (Counts only, null heavy arrays) plus origin & DataProduct container.
        var ordersCard = semanticList.Value.Items.Single(i => i.Name == "orders");
        ordersCard.Kind.ShouldBe("SEMANTIC_MODEL");
        ordersCard.Container!.Kind.ShouldBe("DATA_PRODUCT");
        ordersCard.Container.Id.ShouldBe(ordersProduct.Id);
        ordersCard.Origin.ShouldBe(new ExternalCatalogOriginDto("analytics", "public", "orders"));
        ordersCard.SamplesAvailable.ShouldBeFalse();
        ordersCard.Semantic.ShouldNotBeNull();
        ordersCard.Semantic.Counts.ShouldNotBeNull();
        ordersCard.Semantic.Counts.Metrics.ShouldBe(4);
        ordersCard.Semantic.Counts.Dimensions.ShouldBe(3);
        ordersCard.Semantic.Counts.Facts.ShouldBe(2);
        ordersCard.Semantic.Metrics.ShouldBeNull();
        ordersCard.Semantic.Dimensions.ShouldBeNull();
        ordersCard.Semantic.Facts.ShouldBeNull();

        // Ownerless secret_model fails closed on single-object endpoint too (reveals nothing).
        var secretId = SemanticVirtualTables.IdentifierFor("secret_model").ToString();
        var secretGet = await rig.ExternalReader.GetObjectAsync(caller, secretId);
        secretGet.IsSuccess.ShouldBeFalse();

        // Single-object endpoint returns the complete cube even without base-table data consent (zero rows exposed).
        var ordersVirtualId = SemanticVirtualTables.IdentifierFor("orders");
        var detail = await rig.ExternalReader.GetObjectAsync(caller, ordersVirtualId.ToString());
        detail.IsSuccess.ShouldBeTrue();
        detail.Value!.Kind.ShouldBe("SEMANTIC_MODEL");
        detail.Value.Origin.ShouldBe(new ExternalCatalogOriginDto("analytics", "public", "orders"));
        detail.Value.SamplesAvailable.ShouldBeFalse();

        var cube = detail.Value.Semantic!;
        cube.PrimaryEntity.ShouldBe("order_id");
        cube.DefaultTimeDimension.ShouldBe("order_date");
        cube.Counts!.Metrics.ShouldBe(4);
        cube.Metrics!.Count.ShouldBe(4);
        cube.Facts!.Count.ShouldBe(2);

        // Simple metric metadata + safe join dimensions + never leaks SQL filter / gateway RLS.
        var gross = cube.Metrics.Single(m => m.Name == "gross_revenue");
        gross.Kind.ShouldBe("simple");
        gross.Label.ShouldBe("Gross Revenue");
        gross.ShortLabel.ShouldBe("Gross Rev");
        gross.Group.ShouldBe(["Finance", "Revenue"]);
        gross.Unit.ShouldBe("EUR");
        gross.Format.ShouldBe(new DiscoverySemanticFormat("currency", "EUR", 2, "auto"));
        gross.FilterText.ShouldBe("Excludes cancelled orders");
        gross.Synonyms.ShouldBe(["revenue", "sales"]);
        gross.Granularities.ShouldBe(["day", "week", "month", "quarter", "year"]);
        gross.Dimensions!.ShouldContain("customer_segment");
        gross.Dimensions!.ShouldNotContain("sku");

        var ratio = cube.Metrics.Single(m => m.Name == "avg_order_value");
        ratio.Kind.ShouldBe("ratio");
        ratio.Inputs!.Select(static i => (i.Metric, i.Role)).ShouldBe([("gross_revenue", "numerator"), ("orders_cnt_112", "denominator")]);

        var derived = cube.Metrics.Single(m => m.Name == "net_revenue");
        derived.Kind.ShouldBe("derived");
        derived.Expression.ShouldBe("gross_revenue * 0.9");

        // Ordered hierarchy, facts (including dbt 1.12 metric_aggregation_params), entities, saved query examples.
        var hierarchy = cube.Hierarchies!.Single(h => h.Name == "fiscal");
        hierarchy.Levels.ShouldBe(["fiscal_year", "order_date"]);
        cube.Facts.Select(static f => f.Name).ShouldContain("order_amount");
        cube.Facts.Select(static f => f.Name).ShouldContain("orders_cnt_112");
        cube.Entities!.Single(e => e.Name == "order_id").Kind.ShouldBe("primary");
        var example = cube.Examples!.Single(e => e.Name == "monthly_revenue_by_segment");
        example.Metrics.ShouldBe(["gross_revenue", "avg_order_value"]);
        example.GroupBy.ShouldBe(["customer_segment", "order_date__month"]);

        // Serialized cube never contains raw metric SQL filter or base-table RLS policy text.
        var detailJson = JsonSerializer.Serialize(cube);
        detailJson.ShouldNotContain("secret_filter");
        detailJson.ShouldNotContain("tenant_rls_secret");

        // Discovery & MCP describe_dataset return identical semantic cube with zero samples.
        var discObj = await rig.Discovery.GetAsync(ordersVirtualId, DiscoveryTestBuilder.Caller(caller));
        discObj.ShouldNotBeNull();
        JsonSerializer.Serialize(discObj.Semantic).ShouldBe(detailJson);

        var mcpDesc = await rig.McpCatalog.DescribeDatasetAsync(caller, ordersVirtualId.ToString());
        mcpDesc.Kind.ShouldBe("SEMANTIC_MODEL");
        JsonSerializer.Serialize(mcpDesc.Semantic).ShouldBe(detailJson);
    }

    [Fact]
    public async Task FacetsOriginFilter_AndDatabricksMetricViewCube_MatchAcrossUserAndAppOnly()
    {
        using var rig = BuildRig();
        var syncCaller = new Autheris.Application.Products.ProductCaller(new Sid("ci"), IsDataProductAdmin: false, ViaSyncPath: true);
        await rig.Ingestion.ParseAndIngestAsync(BuildDbtManifestJson(), syncCaller);

        foreach (var caller in new[] { MakeUserCaller(), MakeAppCaller() })
        {
            var facets = await rig.ExternalReader.GetFacetsAsync(caller);
            facets.IsSuccess.ShouldBeTrue();
            var analyticsDomain = facets.Value!.Domains.Single(d => d.Domain == "analytics");
            // 3 base tables + 3 visible semantic models (orders, customers, order_items) grouped under analytics/public!
            analyticsDomain.Schemas.Single(s => s.Schema == "public").Count.ShouldBe(6);

            var filteredByOrigin = await rig.ExternalReader.ListObjectsAsync(
                caller,
                new ExternalCatalogListQuery(Kind: "SEMANTIC_MODEL", Domain: "analytics", Schema: "public"));
            filteredByOrigin.IsSuccess.ShouldBeTrue();
            filteredByOrigin.Value!.Items.Count.ShouldBe(3);

            var emptyOrigin = await rig.ExternalReader.ListObjectsAsync(
                caller,
                new ExternalCatalogListQuery(Kind: "SEMANTIC_MODEL", Domain: "hr"));
            emptyOrigin.IsSuccess.ShouldBeTrue();
            emptyOrigin.Value!.Items.ShouldBeEmpty();
        }

        // Databricks metric_view (?kind=metric_view) produces the exact same cube structure in Catalog, Discovery & MCP.
        var user = MakeUserCaller();
        var mvList = await rig.ExternalReader.ListObjectsAsync(user, new ExternalCatalogListQuery(Kind: "METRIC_VIEW"));
        mvList.IsSuccess.ShouldBeTrue();
        var mvCard = mvList.Value!.Items.ShouldHaveSingleItem();
        mvCard.Kind.ShouldBe("METRIC_VIEW");
        mvCard.Semantic!.Counts!.Metrics.ShouldBe(1);
        mvCard.Semantic.Metrics.ShouldBeNull();

        var mvGet = await rig.ExternalReader.GetObjectAsync(user, "dbx.analytics.revenue_mv");
        mvGet.IsSuccess.ShouldBeTrue();
        var mvCube = mvGet.Value!.Semantic!;
        mvCube.Backend.ShouldBe("databricks_metric_view");
        mvCube.BaseObjects!.ShouldContain("dbx.analytics.revenue_mv");
        mvCube.Hierarchies!.Single(h => h.Name == "calendar").Levels.ShouldBe(["fiscal_year", "order_month"]);
        var mvMetric = mvCube.Metrics!.Single(m => m.Name == "mv_revenue");
        mvMetric.ShortLabel.ShouldBe("MV Rev");
        mvMetric.Format.ShouldBe(new DiscoverySemanticFormat("currency", "USD", 2, null));
        mvMetric.FilterText.ShouldBe("Completed invoices only");

        var mcpMv = await rig.McpCatalog.DescribeDatasetAsync(user, "dbx.analytics.revenue_mv");
        mcpMv.Kind.ShouldBe("METRIC_VIEW");
        JsonSerializer.Serialize(mcpMv.Semantic).ShouldBe(JsonSerializer.Serialize(mvCube));
    }

    private sealed class CatalogRig : IDisposable
    {
        public required InMemoryTableMetadataRepository Tables { get; init; }
        public required TestConsentRepository Consents { get; init; }
        public required InMemorySemanticCatalog SemanticCatalog { get; init; }
        public required InMemoryDataProductRepository Products { get; init; }
        public required DbtSemanticManifestIngestionService Ingestion { get; init; }
        public required DiscoveryService Discovery { get; init; }
        public required ExternalCatalogReader ExternalReader { get; init; }
        public required McpDatasetCatalog McpCatalog { get; init; }
        public required ContainerVisibilitySnapshotProvider VisibilityProvider { get; init; }
        public required ProtectionSnapshotProvider ProtectionProvider { get; init; }
        public required GovernanceEpochProvider Epochs { get; init; }

        public void Dispose()
        {
            VisibilityProvider.Dispose();
            ProtectionProvider.Dispose();
            Epochs.Dispose();
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset fixedUtc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => fixedUtc;
    }

    private sealed class TestConsentRepository : IConsentRepository
    {
        private readonly List<Consent> _items = [];

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default)
        {
            var set = subjects.ToHashSet();
            return Task.FromResult<IReadOnlyList<Consent>>(_items.Where(c => (c.TableIdentifier == table || c.IsPatternGrant) && c.GranteeSid is { } g && set.Contains(g) && (true) && (c.IsActive(atTime, IndividualGrantLimits.Unbounded) || (c.Effect == ConsentEffect.Deny && c.ValidFrom > atTime))).ToList());
        }

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default)
        {
            var at = atTime ?? FixedNow;
            var set = subjects.ToHashSet();
            return Task.FromResult<IReadOnlyList<Consent>>(_items.Where(c => c.GranteeSid is { } g && set.Contains(g) && (true) && (c.IsActive(at, IndividualGrantLimits.Unbounded) || (c.Effect == ConsentEffect.Deny && c.ValidFrom > at))).ToList());
        }

        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => Task.FromResult(_items.FirstOrDefault(c => c.Id == consentId));
        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) { _items.Add(consent); return Task.FromResult(consent); }
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) => Task.FromResult(new Autheris.Application.Governance.Paging.ConsentPage([], null));
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) { _items.AddRange(create); return Task.CompletedTask; }

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class StaticCatalogVersionProvider : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(new CatalogVersion(1, 1));
        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult("1:1");
    }

    private sealed class NoopChangeNotifier : IGovernanceChangeNotifier
    {
        public IDisposable Subscribe(Action<GovernanceChangeEvent> handler) => new Token();
        public Task NotifyAsync(GovernanceChangeEvent change, CancellationToken ct = default) => Task.CompletedTask;
        private sealed class Token : IDisposable { public void Dispose() { } }
    }

    private sealed class NoopWorkflowConfigRepo : IConsentWorkflowConfigRepository
    {
        public Task<ConsentWorkflowRoute?> ResolveWorkflowRouteAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<ConsentWorkflowRoute?>(null);
        public Task<ExternalWorkflowSystem?> GetExternalWorkflowSystemAsync(Guid systemId, CancellationToken ct = default) =>
            Task.FromResult<ExternalWorkflowSystem?>(null);
    }

    private sealed class NoopCatalogChangeStore : ICatalogChangeStore
    {
        public Task<IReadOnlyDictionary<string, CatalogObjectVersionRow>> GetObjectVersionsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<string, CatalogObjectVersionRow>>(new Dictionary<string, CatalogObjectVersionRow>());
        public Task<long> ApplyVersionChangesAsync(IReadOnlyList<CatalogVersionUpsert> upserts, DateTimeOffset changedAt, CancellationToken ct = default) =>
            Task.FromResult(0L);
        public Task<CatalogChangesFeedResult> ReadCatalogChangesAsync(long sinceSeq, int limit, CancellationToken ct = default) =>
            Task.FromResult(new CatalogChangesFeedResult([], 0));
    }

    private sealed class NoopExecutionService : IGatewayExecutionService
    {
        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(ClaimsPrincipal? principal, TableIdentifier table, int? first = null, int? after = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(ClaimsPrincipal? principal, TableIdentifier table, int? first, int? after, IReadOnlyDictionary<string, object?>? queryArguments, IReadOnlyList<string>? requestedFields = null, IReadOnlyDictionary<string, string[]>? requestHeaders = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<TableAccessDecision> CheckTableAccessAsync(ClaimsPrincipal? principal, TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class TestDomainRepository : IGovernanceDomainRepository, IGovernanceEpochStore
    {
        private readonly Dictionary<Guid, GovernanceDomain> _domains = [];
        private readonly Dictionary<Guid, Guid> _tableToDomain = [];

        public Task<long> GetEpochAsync(CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(CancellationToken ct = default) => Task.FromResult(2L);
        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(int limit = 100, int offset = 0, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<GovernanceDomain>>(_domains.Values.Where(d => true).Skip(offset).Take(limit).ToList());
        public Task<GovernanceDomain?> GetAsync(Guid domainId, CancellationToken ct = default) =>
            Task.FromResult(_domains.GetValueOrDefault(domainId));
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default)
        {
            var stored = domain with { Version = expectedVersion + 1 };
            _domains[domain.Id] = stored;
            return Task.FromResult(new GovernanceDomainUpsertResult(expectedVersion == 0 ? GovernanceDomainWriteStatus.Created : GovernanceDomainWriteStatus.Updated, stored));
        }
        public Task<bool> DeleteAsync(Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            Task.FromResult(_domains.Remove(domainId));
        public Task<GovernanceDomain> EnsureUnassignedAsync(CancellationToken ct = default)
        {
            if (!_domains.TryGetValue(Guid.Empty, out var d))
            {
                d = new GovernanceDomain(Guid.Empty, "Unassigned", null, null, null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, true, 1, FixedNow, FixedNow);
                _domains[Guid.Empty] = d;
            }
            return Task.FromResult(d);
        }
        public Task AssignTablesAsync(Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default)
        {
            foreach (var tableId in tableIds) _tableToDomain[tableId] = domainId;
            return Task.CompletedTask;
        }
        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<(ObjectProtection?, IReadOnlyDictionary<string, ObjectProtection>)>((null, new Dictionary<string, ObjectProtection>()));
        public Task SetProtectionAsync(Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task SetTableProtectionAsync(Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default) => Task.CompletedTask;
        public Task<ContainerDefaults> GetContainerForTableAsync(Guid tableId, CancellationToken ct = default)
        {
            if (_tableToDomain.TryGetValue(tableId, out var domainId) &&
                _domains.TryGetValue(domainId, out var domain))
            {
                return Task.FromResult(new ContainerDefaults(
                    new ContainerRef(ContainerKind.Domain, domain.Id),
                    domain.OwnerGroupSid,
                    domain.DefaultClass,
                    domain.Visibility,
                    IsValid: !domain.IsSystemUnassigned));
            }
            return Task.FromResult(ContainerDefaults.Unassigned);
        }
    }
}
