namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Equivalence, per-query coverage routing, dbt 1.12 simple-metric mapping, star-schema flattened dimension pushdown,
/// fallback, and explicit backend forcing tests for Databricks metric views (#1389).
/// </summary>
public sealed partial class SemanticMetricViewBackendEquivalenceTests
{
    private const string ReaderSid = "S-1-5-21-EQUIV-READER";

    private static readonly TableIdentifier OrdersId = new("sqlsrv", "dbo", "orders");
    private static readonly TableIdentifier CustomersId = new("sqlsrv", "dbo", "customers");
    private static readonly TableIdentifier OrdersMvId = new("dbx", "analytics", "orders_mv");

    private sealed record OrderRow(int OrderId, int CustomerId, string Status, DateOnly OrderDate, decimal NetAmount, decimal Discount);
    private sealed record CustomerRow(int CustomerId, string Region, string Tier);

    private static readonly List<OrderRow> OrdersData =
    [
        new(1, 10, "completed", new DateOnly(2026, 1, 5), 100m, 10m),
        new(2, 10, "completed", new DateOnly(2026, 1, 12), 150m, 15m),
        new(3, 20, "completed", new DateOnly(2026, 1, 19), 50m, 5m),
        new(4, 20, "completed", new DateOnly(2026, 1, 22), 200m, 20m),
        new(5, 20, "completed", new DateOnly(2026, 1, 25), 300m, 30m),
        new(6, 30, "completed", new DateOnly(2026, 2, 2), 400m, 40m),
        new(7, 30, "cancelled", new DateOnly(2026, 2, 5), 999m, 0m)
    ];

    private static readonly List<CustomerRow> CustomersData =
    [
        new(10, "EU", "gold"),
        new(20, "EU", "silver"),
        new(30, "US", "gold")
    ];

    private static ClaimsPrincipal MakeCaller(string sid = ReaderSid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst")        ], "TestAuth")));

    private const string SemanticManifestJson = """
    {
      "project_configuration": { "version": "1.12.6" },
      "semantic_models": [
        {
          "name": "orders",
          "description": "Sales orders on SQL Server",
          "node_relation": { "relation_name": "sqlsrv.dbo.orders" },
          "meta": {
            "metric_view": "dbx.analytics.orders_mv"
          },
          "entities": [
            { "name": "order", "type": "primary", "expr": "order_id" },
            { "name": "customer", "type": "foreign", "expr": "customer_id" }
          ],
          "measures": [
            { "name": "legacy_discount", "agg": "sum", "expr": "discount", "description": "Total discount" }
          ],
          "dimensions": [
            { "name": "status", "type": "categorical" },
            { "name": "order_date", "type": "time", "type_params": { "time_granularity": "day" } }
          ]
        },
        {
          "name": "customers",
          "description": "Customer dimension",
          "node_relation": { "relation_name": "sqlsrv.dbo.customers" },
          "entities": [
            { "name": "customer", "type": "primary", "expr": "customer_id" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "region", "type": "categorical" },
            { "name": "tier", "type": "categorical" }
          ]
        }
      ],
      "metrics": [
        {
          "name": "total_revenue",
          "type": "simple",
          "label": "Total Revenue",
          "filter": "{{ Dimension('status') }} = 'completed'",
          "type_params": {
            "expr": "net_amount",
            "metric_aggregation_params": {
              "semantic_model": "orders",
              "agg": "sum",
              "agg_time_dimension": "order_date"
            }
          }
        },
        {
          "name": "order_count",
          "type": "simple",
          "label": "Order Count",
          "filter": "{{ Dimension('status') }} = 'completed'",
          "type_params": {
            "expr": "1",
            "metric_aggregation_params": {
              "semantic_model": "orders",
              "agg": "count",
              "agg_time_dimension": "order_date"
            }
          }
        },
        {
          "name": "avg_order_value",
          "type": "ratio",
          "label": "Average Order Value",
          "type_params": {
            "numerator": { "name": "total_revenue" },
            "denominator": { "name": "order_count" }
          }
        },
        {
          "name": "discount_total",
          "type": "simple",
          "label": "Total Discount",
          "type_params": {
            "measure": "legacy_discount"
          }
        }
      ]
    }
    """;

    private static TableMetadata MakeOrdersTable() => new()
    {
        Identifier = OrdersId,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "SqlServer",
            SourceName = "sqlsrv",
            SchemaName = "dbo",
            TableName = "orders",
            IsActive = true,
            NonPersonal = true,
            ObjectKind = DiscoveryObjectKind.Table
        },
        Columns =
        [
            new TableColumn { ColumnName = "order_id", DataType = "int" },
            new TableColumn { ColumnName = "customer_id", DataType = "int" },
            new TableColumn { ColumnName = "status", DataType = "varchar" },
            new TableColumn { ColumnName = "order_date", DataType = "date" },
            new TableColumn { ColumnName = "net_amount", DataType = "decimal(18,2)" },
            new TableColumn { ColumnName = "discount", DataType = "decimal(18,2)" }
        ]
    };

    private static TableMetadata MakeCustomersTable() => new()
    {
        Identifier = CustomersId,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "SqlServer",
            SourceName = "sqlsrv",
            SchemaName = "dbo",
            TableName = "customers",
            IsActive = true,
            NonPersonal = true,
            ObjectKind = DiscoveryObjectKind.Table
        },
        Columns =
        [
            new TableColumn { ColumnName = "customer_id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "tier", DataType = "varchar" }
        ]
    };

    private static TableMetadata MakeOrdersMetricView(
        string? revAgg = "sum",
        string? revExpr = "net_amount",
        bool includeRegion = true,
        bool includeTier = false,
        string? declaredGrain = null)
    {
        var cols = new List<TableColumn>
        {
            new() { ColumnName = "status", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new() { ColumnName = "order_date", DataType = "date", Role = MetricViewColumnRole.Dimension },
            new()
            {
                ColumnName = "total_revenue",
                DataType = "decimal(18,2)",
                Role = MetricViewColumnRole.Measure,
                Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["autheris.metric"] = "total_revenue",
                    ["autheris.agg"] = revAgg ?? "sum",
                    ["autheris.expr"] = revExpr ?? "net_amount"
                }
            },
            new()
            {
                ColumnName = "order_count",
                DataType = "bigint",
                Role = MetricViewColumnRole.Measure,
                Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["autheris.metric"] = "order_count",
                    ["autheris.agg"] = "count",
                    ["autheris.expr"] = "1"
                }
            },
            new()
            {
                ColumnName = "row_count",
                DataType = "bigint",
                Role = MetricViewColumnRole.Measure
            }
        };

        if (includeRegion)
        {
            cols.Add(new TableColumn
            {
                ColumnName = "region",
                DataType = "string",
                Role = MetricViewColumnRole.Dimension,
                Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["autheris.dimension"] = "customer__region"
                }
            });
        }

            if (includeTier)
            {
                cols.Add(new TableColumn { ColumnName = "tier", DataType = "string", Role = MetricViewColumnRole.Dimension });
            }

        var sourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["semantic_model"] = "orders"
        };
        if (!string.IsNullOrWhiteSpace(declaredGrain))
        {
            sourceMeta["grain"] = declaredGrain;
        }

        return new TableMetadata
        {
            Identifier = OrdersMvId,
            NonPersonal = true,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "Databricks",
                SourceName = "dbx",
                SchemaName = "analytics",
                TableName = "orders_mv",
                IsActive = true,
                NonPersonal = true,
                ObjectKind = DiscoveryObjectKind.MetricView,
                MetricViewCountMeasure = "row_count",
                SourceMeta = sourceMeta
            },
            Columns = cols
        };
    }

    private static Consent AllowAllCols(TableIdentifier tableId, string sid, params string[] cols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = tableId,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = cols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
    };

    private static async Task<(
        SemanticMetricQueryService Service,
        SemanticWebSqlExecutionService WebSql,
        InMemorySemanticCatalog Catalog,
        RecordingSqlExecutor SqlExecutor,
        List<string> Warnings)> CreateHarnessAsync(
        TableMetadata mvTable,
        string manifestJson = SemanticManifestJson,
        int defaultMinGroupSize = 1)
    {
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sqlsrv" }
        });

        var orders = MakeOrdersTable();
        var customers = MakeCustomersTable();
        var metaRepo = new InMemoryTableMetadataRepository(orders, customers, mvTable);
        var consentRepo = new InMemoryConsentRepository(
            AllowAllCols(OrdersId, ReaderSid, "order_id", "customer_id", "status", "order_date", "net_amount", "discount"),
            AllowAllCols(CustomersId, ReaderSid, "customer_id", "region", "tier"),
            AllowAllCols(mvTable.Identifier, ReaderSid, mvTable.Columns.Select(c => c.ColumnName).ToArray()));
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            new NullConsentCacheService(),
            typedPolicies: GovernedTestSupport.TypedPolicies());

        var catalog = new InMemorySemanticCatalog(opts);
        var logger = new ListLogger<DbtSemanticManifestIngestionService>();
        var ingestion = new DbtSemanticManifestIngestionService(
            catalog,
            logger,
            metaRepo,
            gatewayOptions: opts,
            consentRepository: consentRepo);
        await ingestion.ParseAndIngestAsync(manifestJson);

        // Without a default minimum both routes return every group.
        var analyticsOpts = Options.Create(new AnalyticsOptions { Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = defaultMinGroupSize } });
        var rewriter = new GovernedSqlRewriter(
            opts,
            consentResolution: resolution,
            tableRepository: metaRepo,
            consentRepository: consentRepo,
            policyFactory: GovernedTestSupport.PolicyFactory(metaRepo),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            analyticsOptions: analyticsOpts,
            accessDecisionPoint: pdp);

        var sqlExec = new RecordingSqlExecutor(rewriter);
        var aggService = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new OrdersStaticExecutor()],
            analyticsOptions: analyticsOpts);

        var service = new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            sqlExecutionService: sqlExec,
            analyticsOptions: analyticsOpts);

        var webSql = new SemanticWebSqlExecutionService(catalog, service, opts);
        return (service, webSql, catalog, sqlExec, logger.Messages);
    }

    [Fact]
    public async Task FlattenedStarSchemaMetricView_AndTableBackend_ProduceIdenticalResults_ForDbt112SimpleAndRatioMetrics()
    {
        var (service, _, _, sqlExec, _) = await CreateHarnessAsync(MakeOrdersMetricView());
        var caller = MakeCaller();

        var requestBase = new MetricQueryRequest(
            Metrics: ["total_revenue", "order_count", "avg_order_value"],
            GroupBy: ["customer__region", "order_date__month"],
            OrderBy: [new TableOrderBy("total_revenue", Descending: true)]);

        var tableResult = await service.QueryMetricsAsync(
            caller,
            requestBase with { PreferredBackend = SemanticBackendKind.SqlEngine });
        var mvResult = await service.QueryMetricsAsync(
            caller,
            requestBase with { PreferredBackend = SemanticBackendKind.DatabricksMetricView });
        var autoResult = await service.QueryMetricsAsync(caller, requestBase);

        tableResult.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        tableResult.Enforcement.ShouldBe(SemanticEnforcementMode.AutherisGateway);

        mvResult.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        mvResult.Enforcement.ShouldBe(SemanticEnforcementMode.Hybrid);

        autoResult.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        autoResult.Enforcement.ShouldBe(SemanticEnforcementMode.Hybrid);

        // Both routes return identical groups, keys, counts, and metric numbers.
        mvResult.Groups.Count.ShouldBe(tableResult.Groups.Count);
        mvResult.Groups.Count.ShouldBe(2);
        for (int i = 0; i < tableResult.Groups.Count; i++)
        {
            mvResult.Groups[i].GroupKey["customer__region"].ShouldBe(tableResult.Groups[i].GroupKey["customer__region"]);
            mvResult.Groups[i].GroupKey["order_date__month"].ShouldBe(tableResult.Groups[i].GroupKey["order_date__month"]);
            mvResult.Groups[i].Aggregates["total_revenue"].ShouldBe(tableResult.Groups[i].Aggregates["total_revenue"]);
            mvResult.Groups[i].Aggregates["order_count"].ShouldBe(tableResult.Groups[i].Aggregates["order_count"]);
            mvResult.Groups[i].Aggregates["avg_order_value"].ShouldBe(tableResult.Groups[i].Aggregates["avg_order_value"]);
        }

        // Verify the metric-view SQL pushed MEASURE() directly onto orders_mv without JOINs.
        var mvSql = sqlExec.CompiledSqls.Last(s => s.Contains("orders_mv", StringComparison.OrdinalIgnoreCase));
        mvSql.ShouldContain("MEASURE(");
        mvSql.ShouldNotContain(" JOIN ");
    }

    /// <summary>
    /// A group below the minimum takes one more group with it, or the ungrouped total minus the returned groups would be the small one. This
    /// holds with a limit as well: it applies after the suppression.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData(1, null)]
    [InlineData(1, 1)]
    [InlineData(4, null)]
    public async Task A_small_group_of_a_metric_view_is_withheld_together_with_a_complementary_group(int swissOrders, int? limit)
    {
        var view = MakeOrdersMetricView();
        view = view with { MinGroupSize = 3, Table = view.Table with { MinGroupSize = 3 } };
        var (service, _, _, sqlExec, _) = await CreateHarnessAsync(view);
        sqlExec.Customers = [new(10, "EU", "gold"), new(20, "US", "gold"), new(30, "CH", "gold")];
        sqlExec.Orders = new (int Customer, int Count)[] { (10, 6), (20, 5), (30, swissOrders) }
            .SelectMany(c => Enumerable.Range(0, c.Count).Select(i => new OrderRow((c.Customer * 100) + i, c.Customer, "completed", new DateOnly(2026, 1, 5), 10m, 1m)))
            .ToList();

        var result = await service.QueryMetricsAsync(MakeCaller(), new MetricQueryRequest(
            Metrics: ["total_revenue"], GroupBy: ["customer__region"], OrderBy: [new TableOrderBy("total_revenue", Descending: true)], Limit: limit)
        { PreferredBackend = SemanticBackendKind.DatabricksMetricView });

        result.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        result.Groups.Select(g => g.GroupKey["customer__region"]).ShouldBe(swissOrders < 3 ? ["EU"] : ["EU", "US", "CH"]);
        result.Suppressed.ShouldBe(swissOrders < 3);
    }

    [Fact]
    public async Task FlattenedMetricView_WithJoinedDimensionFilter_ProducesIdenticalResultsToTableRoute()
    {
        var (service, _, _, _, _) = await CreateHarnessAsync(MakeOrdersMetricView());
        var caller = MakeCaller();

        var where = TableFilterClause.FromTrinoText("customer__region = 'EU'", ["customer__region"]);
        var request = new MetricQueryRequest(
            Metrics: ["total_revenue", "order_count"],
            GroupBy: ["customer__region"],
            Where: where);

        var tableResult = await service.QueryMetricsAsync(caller, request with { PreferredBackend = SemanticBackendKind.SqlEngine });
        var mvResult = await service.QueryMetricsAsync(caller, request with { PreferredBackend = SemanticBackendKind.DatabricksMetricView });

        tableResult.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        mvResult.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);

        mvResult.Groups.ShouldHaveSingleItem();
        mvResult.Groups[0].GroupKey["customer__region"].ShouldBe("EU");
        mvResult.Groups[0].Aggregates["total_revenue"].ShouldBe(tableResult.Groups[0].Aggregates["total_revenue"]);
        mvResult.Groups[0].Aggregates["total_revenue"].ShouldBe(800m);
        mvResult.Groups[0].Aggregates["order_count"].ShouldBe(5L);
    }

    [Fact]
    public async Task UncoveredDimensionMetricFilterOrGrain_FallsBackToTableBackend_WhileForcedMetricViewFailsClosed()
    {
        var (service, _, _, _, _) = await CreateHarnessAsync(MakeOrdersMetricView(includeRegion: true, includeTier: false, declaredGrain: "month"));
        var caller = MakeCaller();

        // 1. Uncovered dimension ('tier') -> seamless fallback to SqlEngine.
        var uncoveredDim = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["tier"]));
        uncoveredDim.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        uncoveredDim.Groups.Count.ShouldBe(2);

        // 2. Uncovered metric ('discount_total') -> seamless fallback to SqlEngine.
        var uncoveredMetric = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["discount_total"], GroupBy: ["region"]));
        uncoveredMetric.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        uncoveredMetric.Groups.Sum(g => Convert.ToDecimal(g.Aggregates["discount_total"])).ShouldBe(120m);

        // 3. Uncovered filter column ('tier') -> seamless fallback to SqlEngine.
        var uncoveredFilter = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(
                ["total_revenue"],
                GroupBy: ["region"],
                Where: TableFilterClause.FromTrinoText("tier = 'gold'", ["tier"])));
        uncoveredFilter.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        uncoveredFilter.Groups.Count.ShouldBe(2);

        // 4. Finer grain ('day') than view grain ('month') -> seamless fallback to SqlEngine.
        var finerGrain = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["order_date__day"]));
        finerGrain.Backend.ShouldBe(SemanticBackendKind.SqlEngine);

        // 5. Explicit PreferredBackend = DatabricksMetricView when uncovered -> fails closed!
        var forcedEx = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(
                caller,
                new MetricQueryRequest(["total_revenue"], GroupBy: ["tier"])
                {
                    PreferredBackend = SemanticBackendKind.DatabricksMetricView
                }));
        forcedEx.ErrorCode.ShouldBe("SEMANTIC_BACKEND_UNAVAILABLE");

        // 6. Unknown PreferredBackend fails closed.
        await Should.ThrowAsync<ArgumentException>(() =>
            service.QueryMetricsAsync(
                caller,
                new MetricQueryRequest(["total_revenue"]) { PreferredBackend = "unknown_backend" }));
    }

    [Fact]
    public async Task WebSqlHint_ForcesBackend_BetweenSqlEngineAndDatabricksMetricView()
    {
        var (_, webSql, _, _, _) = await CreateHarnessAsync(MakeOrdersMetricView());
        var caller = MakeCaller();

        SemanticExecutionMetadata? sqlMeta = null;
        var sqlRes = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "/*+ semantic_backend(sql_engine) */ SELECT region, MEASURE(total_revenue) AS rev FROM semantic.metrics GROUP BY region")
            {
                OnSemanticMetadata = m => sqlMeta = m
            },
            caller);
        sqlMeta!.Backend.ShouldBe(SemanticBackendKind.SqlEngine);

        SemanticExecutionMetadata? mvMeta = null;
        var mvRes = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "/*+ semantic_backend(databricks_metric_view) */ SELECT region, MEASURE(total_revenue) AS rev FROM semantic.metrics GROUP BY region")
            {
                OnSemanticMetadata = m => mvMeta = m
            },
            caller);
        mvMeta!.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);

        sqlRes.RowCount.ShouldBe(mvRes.RowCount);
        sqlRes.Rows.OrderBy(r => r["region"]?.ToString()).Select(r => r["rev"])
            .ShouldBe(mvRes.Rows.OrderBy(r => r["region"]?.ToString()).Select(r => r["rev"]));
    }

    [Fact]
    public async Task ReverseDeclaredMetricView_ViaDbtModelSync_WorksWithoutManifestPointer()
    {
        // Semantic manifest without any meta.metric_view pointer.
        var noPointerManifest = SemanticManifestJson.Replace("""
          "meta": {
            "metric_view": "dbx.analytics.orders_mv"
          },
""", string.Empty, StringComparison.Ordinal);

        // Metric view ingested via DbtCatalogTableFactory from dbt model with materialized: metric_view.
        var dbtModel = new DbtModelDefinition(
            UniqueId: "model.proj.orders_mv",
            Name: "orders_mv",
            Database: "dbx",
            Schema: "analytics",
            Materialization: "metric_view",
            Description: "Orders acceleration metric view",
            Tags: [],
            Meta: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["autheris.semantic_model"] = "orders", ["autheris.count_measure"] = "row_count" },
            Columns: new Dictionary<string, DbtColumnDefinition>(StringComparer.OrdinalIgnoreCase)
            {
                ["region"] = new("region", "string", null, [], new Dictionary<string, string> { ["autheris.column_role"] = "dimension", ["autheris.dimension"] = "customer__region" }),
                ["status"] = new("status", "string", null, [], new Dictionary<string, string> { ["autheris.column_role"] = "dimension" }),
                ["total_revenue"] = new("total_revenue", "decimal(18,2)", null, [], new Dictionary<string, string> { ["autheris.column_role"] = "measure", ["autheris.metric"] = "total_revenue", ["autheris.agg"] = "sum", ["autheris.expr"] = "net_amount" }),
                ["row_count"] = new("row_count", "bigint", null, [], new Dictionary<string, string> { ["autheris.column_role"] = "measure" })
            },
            DependsOnNodes: []);

        var gwOpts = new GatewayOptions
        {
            Dbt = new DbtOptions { ActivateNewTables = true },
            DataSources = new SqlDataSourceOptions { Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase) { ["dbx"] = new() { Provider = "Databricks" } } }
        };

        var warnings = new List<string>();
        DbtCatalogTableFactory.TryBuild(dbtModel, gwOpts, out var builtMv, out _).ShouldBeTrue();
        builtMv!.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.MetricView);
        builtMv.Table.SourceMeta!["semantic_model"].ShouldBe("orders");

        var (service, _, _, _, _) = await CreateHarnessAsync(builtMv, noPointerManifest, defaultMinGroupSize: 5);
        var result = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));

        result.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        // US has only 1 completed order (< DefaultMinGroupSize = 5 on the dbt-created view). With US hidden, EU is the only other group and is
        // withheld too (complementary suppression: never exactly one hidden group), so nothing is returned and the result reports the suppression.
        result.Groups.ShouldBeEmpty();
        result.Suppressed.ShouldBeTrue();
    }

    private sealed class OrdersStaticExecutor : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default)
        {
            var rows = OrdersData.Select(o => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = o.OrderId,
                ["customer_id"] = o.CustomerId,
                ["status"] = o.Status,
                ["order_date"] = o.OrderDate,
                ["net_amount"] = o.NetAmount,
                ["discount"] = o.Discount
            }).ToList();
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(rows);
        }
    }

    private sealed class RecordingSqlExecutor(GovernedSqlRewriter rewriter) : IGovernedSqlExecutionService
    {
        public List<string> CompiledSqls { get; } = [];
        public List<OrderRow> Orders { get; set; } = OrdersData;
        public List<CustomerRow> Customers { get; set; } = CustomersData;

        public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            CancellationToken ct = default)
        {
            var rewrite = await rewriter.RewriteCoreAsync(
                request.Sql,
                user,
                request.DataSourceName,
                dmlContext: null,
                ct,
                plannedTableRead: request.PlannedTableRead,
                transport: request.Transport,
                plannedTableDecisions: request.PlannedTableDecisions,
                plannedMinGroupSize: request.PlannedMinGroupSize,
                plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent,
                plannedSmallGroupsReturned: request.PlannedSmallGroupsReturned).ConfigureAwait(false);
            var compiled = rewrite.Compiled.Sql;
            CompiledSqls.Add(compiled);
            return ThroughGroupSizeReader(EvaluateInMemory(compiled, request.Parameters, rewrite.Compiled.Parameters), rewrite);
        }

        /// <summary>What production does to the source rows: a statement with the hidden count measure passes the group size reader.</summary>
        private static GovernedSqlResult ThroughGroupSizeReader(GovernedSqlResult source, Autheris.Application.Sql.Internal.GovernedRewrite rewrite)
        {
            if (rewrite.MetricViewHiddenCountAlias is not { } alias || source.Rows.Count == 0)
            {
                return source;
            }

            var columns = source.Columns.ToList();
            using var table = new System.Data.DataTable();
            foreach (var column in columns)
            {
                table.Columns.Add(column, typeof(object));
            }

            var hidden = table.Columns.Add(alias, typeof(long)).Ordinal;
            foreach (var row in source.Rows)
            {
                table.Rows.Add([.. columns.Select(c => row[c] ?? DBNull.Value), row["__autheris_group_count"]]);
            }

            using var reader = new MetricViewGroupSizeDataReader(table.CreateDataReader(), hidden, rewrite.MetricViewMinGroupSize);
            var kept = new List<IReadOnlyDictionary<string, object?>>();
            while (reader.Read())
            {
                kept.Add(columns.Select((c, i) => (c, Value: reader.GetValue(i))).ToDictionary(x => x.c, x => (object?)x.Value, StringComparer.OrdinalIgnoreCase));
            }

            return new GovernedSqlResult(source.OriginalSql, columns, kept, kept.Count, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;

        private static bool HasParam(
            IReadOnlyDictionary<string, object?>? reqParams,
            IReadOnlyList<TrinoSqlEngine.Ast.Emit.BoundParameter>? compiledParams,
            string expected) =>
            (reqParams is not null && reqParams.Values.Any(v => string.Equals(v?.ToString(), expected, StringComparison.OrdinalIgnoreCase))) ||
            (compiledParams is not null && compiledParams.Any(p => string.Equals(p.Value?.ToString(), expected, StringComparison.OrdinalIgnoreCase)));

        private GovernedSqlResult EvaluateInMemory(
            string sql,
            IReadOnlyDictionary<string, object?>? reqParams,
            IReadOnlyList<TrinoSqlEngine.Ast.Emit.BoundParameter>? compiledParams)
        {
            var joined = from o in Orders
                         join c in Customers on o.CustomerId equals c.CustomerId
                         select (Order: o, Customer: c);

            if (sql.Contains("= 'completed'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "completed"))
            {
                joined = joined.Where(x => x.Order.Status == "completed");
            }

            if (sql.Contains("= 'EU'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "EU"))
            {
                joined = joined.Where(x => x.Customer.Region == "EU");
            }

            if (sql.Contains("= 'gold'", StringComparison.OrdinalIgnoreCase) ||
                HasParam(reqParams, compiledParams, "gold"))
            {
                joined = joined.Where(x => x.Customer.Tier == "gold");
            }

            // The governed derived tables project only the columns a statement reads (#1681), so the tier column no longer shows up in
            // every statement: a GROUP BY on it (either quoting style) marks the tier grouping.
            bool hasTier = System.Text.RegularExpressions.Regex.IsMatch(sql, @"GROUP BY [^\n]*[\[""]tier[\]""]", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            bool hasRegion = sql.Contains("region", StringComparison.OrdinalIgnoreCase) && !hasTier;
            bool hasMonth = sql.Contains("DATE_TRUNC('month'", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("DATETRUNC(month", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("order_date__month", StringComparison.OrdinalIgnoreCase) ||
                            sql.Contains("order_date_month", StringComparison.OrdinalIgnoreCase);
            bool hasDay = sql.Contains("DATE_TRUNC('day'", StringComparison.OrdinalIgnoreCase) ||
                          sql.Contains("DATETRUNC(day", StringComparison.OrdinalIgnoreCase) ||
                          sql.Contains("order_date__day", StringComparison.OrdinalIgnoreCase);

            var outRows = new List<IReadOnlyDictionary<string, object?>>();
            if (hasTier)
            {
                foreach (var g in joined.GroupBy(x => x.Customer.Tier))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("tier", g.Key)));
                }
            }
            else if (hasRegion && hasMonth)
            {
                foreach (var g in joined.GroupBy(x => (x.Customer.Region, Month: new DateOnly(x.Order.OrderDate.Year, x.Order.OrderDate.Month, 1))))
                {
                    outRows.Add(BuildRow(
                        sql,
                        g.Select(x => x.Order).ToList(),
                        ("customer__region", g.Key.Region),
                        ("region", g.Key.Region),
                        ("order_date__month", g.Key.Month),
                        ("order_date_month", g.Key.Month)));
                }
            }
            else if (hasDay)
            {
                foreach (var g in joined.GroupBy(x => x.Order.OrderDate))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("order_date__day", g.Key)));
                }
            }
            else if (hasRegion)
            {
                foreach (var g in joined.GroupBy(x => x.Customer.Region))
                {
                    outRows.Add(BuildRow(sql, g.Select(x => x.Order).ToList(), ("customer__region", g.Key), ("region", g.Key)));
                }
            }

            if (sql.Contains("ORDER BY \"total_revenue\" DESC", StringComparison.OrdinalIgnoreCase))
            {
                outRows = outRows.OrderByDescending(r => Convert.ToDecimal(r["total_revenue"])).ToList();
            }

            var cols = outRows.Count > 0 ? outRows[0].Keys.ToList() : [];
            return new GovernedSqlResult(sql, cols, outRows, outRows.Count, 1);
        }

        private static IReadOnlyDictionary<string, object?> BuildRow(
            string sql,
            List<OrderRow> orders,
            params (string Key, object? Val)[] dims)
        {
            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, v) in dims)
            {
                row[k] = v;
            }

            if (sql.Contains("total_revenue", StringComparison.OrdinalIgnoreCase))
            {
                row["total_revenue"] = orders.Sum(o => o.NetAmount);
            }

            if (sql.Contains("order_count", StringComparison.OrdinalIgnoreCase))
            {
                row["order_count"] = (long)orders.Count;
            }

            if (sql.Contains("discount_total", StringComparison.OrdinalIgnoreCase) || sql.Contains("legacy_discount", StringComparison.OrdinalIgnoreCase))
            {
                row["legacy_discount"] = orders.Sum(o => o.Discount);
                row["discount_total"] = orders.Sum(o => o.Discount);
            }

            row["__autheris_group_count"] = (long)orders.Count;
            return row;
        }
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add($"[{logLevel}] {formatter(state, exception)}");
    }
}
