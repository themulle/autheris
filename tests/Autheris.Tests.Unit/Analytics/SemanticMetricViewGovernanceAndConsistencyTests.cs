namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Lineage;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Autheris.Tests.Unit.Sql.ResultCache;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Security, governance, consistency-check, and cache-isolation tests for Databricks metric view routing (#1389).
/// </summary>
public sealed class SemanticMetricViewGovernanceAndConsistencyTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string CallerSid = "S-1-5-21-MV-GOV-1";

    private static readonly TableIdentifier OrdersId = new("sqlsrv", "dbo", "orders");
    private static readonly TableIdentifier CustomersId = new("sqlsrv", "dbo", "customers");
    private static readonly TableIdentifier OrdersMvId = new("dbx", "analytics", "orders_mv");

    private static readonly List<(string Region, string Email, decimal Amount)> BackingRows =
    [
        ("EU", "a@eu.example", 100m),
        ("EU", "b@eu.example", 120m),
        ("EU", "c@eu.example", 130m),
        ("EU", "d@eu.example", 140m),
        ("EU", "e@eu.example", 150m),
        ("EU", "f@eu.example", 160m),
        ("US", "u1@us.example", 500m),
        ("US", "u2@us.example", 600m)
    ];

    private static ClaimsPrincipal MakeCaller(string sid = CallerSid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", TenantA.Value)
        ], "TestAuth")));

    private static DbtSemanticManifest BuildManifest(string? metricFilter = null) => new(
        SemanticModels:
        [
            new DbtSemanticModel(
                Name: "orders",
                Description: "Orders",
                NodeRelation: "sqlsrv.dbo.orders",
                Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
                Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
                Dimensions: [new DbtDimension("status", "categorical", null)],
                Meta: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["metric_view"] = "dbx.analytics.orders_mv" }),
            new DbtSemanticModel(
                Name: "customers",
                Description: "Customers",
                NodeRelation: "sqlsrv.dbo.customers",
                Entities: [new DbtEntity("customer_id", "primary")],
                Measures: [],
                Dimensions: [new DbtDimension("region", "categorical", null), new DbtDimension("email", "categorical", null)])
        ],
        Metrics:
        [
            new DbtMetric(
                Name: "total_revenue",
                Type: "simple",
                Description: "Total revenue",
                Label: "Total Revenue",
                Filter: metricFilter,
                TypeParams: null,
                Dimensions: ["region", "email", "status"],
                Measures: [],
                Meta: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                AggregationParams: new DbtMetricAggregationParams("orders", "sum", "amount"))
        ],
        Version: "1.12");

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
            new TableColumn { ColumnName = "amount", DataType = "decimal(18,2)" }
        ]
    };

    private static TableMetadata MakeCustomersTable(bool maskEmail = false)
    {
        var masks = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase);
        if (maskEmail)
        {
            masks["email"] = new MaskingRule { RuleType = "REDACT", Replacement = "***" };
        }

        return new TableMetadata
        {
            Identifier = CustomersId,
            NonPersonal = !maskEmail,
            ColumnMaskingRules = masks,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "SqlServer",
                SourceName = "sqlsrv",
                SchemaName = "dbo",
                TableName = "customers",
                IsActive = true,
                NonPersonal = !maskEmail,
                ObjectKind = DiscoveryObjectKind.Table
            },
            Columns =
            [
                new TableColumn { ColumnName = "customer_id", DataType = "int" },
                new TableColumn { ColumnName = "region", DataType = "varchar" },
                new TableColumn { ColumnName = "email", DataType = "varchar" }
            ]
        };
    }

    private static TableMetadata MakeOrdersMvTable(
        string? agg = "sum",
        string? expr = "amount",
        string? viewFilter = null,
        bool includeEmailWithoutMask = true)
    {
        var cols = new List<TableColumn>
        {
            new() { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new() { ColumnName = "status", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new()
            {
                ColumnName = "total_revenue",
                DataType = "decimal(18,2)",
                Role = MetricViewColumnRole.Measure,
                Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["autheris.metric"] = "total_revenue",
                    ["autheris.agg"] = agg ?? "sum",
                    ["autheris.expr"] = expr ?? "amount"
                }
            },
            new() { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
        };

        if (includeEmailWithoutMask)
        {
            cols.Add(new TableColumn { ColumnName = "email", DataType = "string", Role = MetricViewColumnRole.Dimension });
        }

        var sourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["semantic_model"] = "orders"
        };
        if (!string.IsNullOrWhiteSpace(viewFilter))
        {
            sourceMeta["filter"] = viewFilter;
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

    private static (
        SemanticMetricQueryService Service,
        InMemoryAuditLogRepository AuditRepo,
        InMemoryTableMetadataRepository MetaRepo,
        List<string> Logs) BuildService(
        DbtSemanticManifest manifest,
        TableMetadata customersTable,
        TableMetadata mvTable,
        Consent[] consents,
        IWebSqlResultCache? resultCache = null,
        GatewayOptions? gatewayOverride = null,
        AnalyticsOptions? analyticsOverride = null)
    {
        var gw = gatewayOverride ?? new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sqlsrv" }
        };
        var opts = Options.Create(gw);
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), customersTable, mvTable);
        var consentRepo = new InMemoryConsentRepository(consents);
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            new NullConsentCacheService(),
            typedPolicies: GovernedTestSupport.TypedPolicies());

        var catalog = new InMemorySemanticCatalog(opts);
        catalog.RegisterManifestAsync(manifest, TenantA).GetAwaiter().GetResult();

        var analyticsOpts = Options.Create(analyticsOverride ?? new AnalyticsOptions());
        var rewriter = new GovernedSqlRewriter(
            opts,
            consentResolution: resolution,
            tableRepository: metaRepo,
            consentRepository: consentRepo,
            policyFactory: GovernedTestSupport.PolicyFactory(metaRepo),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            analyticsOptions: analyticsOpts,
            accessDecisionPoint: pdp);

        var sqlExec = new FakeMvSqlExecutor(rewriter);
        var aggService = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new StaticGovExecutor()],
            analyticsOptions: analyticsOpts);
        var logger = new ListLogger<SemanticMetricQueryService>();

        var service = new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            logger: logger,
            sqlExecutionService: sqlExec,
            analyticsOptions: analyticsOpts,
            resultCache: resultCache);

        return (service, auditRepo, metaRepo, logger.Messages);
    }

    private static Consent AllowTable(TableIdentifier id, string sid, params string[] cols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = id,
        TenantId = TenantA,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = cols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
    };

    private static Consent AllowMetric(string metricName, string sid, string? rlsCol = null, string? rlsVal = null, params string[] cols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = new TableIdentifier("metric", "default", $"metric:{metricName}"),
        TenantId = TenantA,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = cols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = rlsCol is null ? [] : [new ConsentRowFilter { ColumnName = rlsCol, Operator = "EQ", ValueType = "string", ValueJson = $"\"{rlsVal}\"" }]
    };

    [Fact]
    [Trait("Category", "Security")]
    public async Task DivergentMetricView_RecordsImportDiagnostic_LogsWarning_AndFailsClosedAgainstPushdown()
    {
        var manifestJson = """
        {
          "version": "1.12",
          "semantic_models": [
            {
              "name": "orders",
              "description": "Orders",
              "node_relation": { "relation_name": "sqlsrv.dbo.orders" },
              "meta": { "metric_view": "dbx.analytics.orders_mv" },
              "entities": [{ "name": "order_id", "type": "primary" }, { "name": "customer_id", "type": "foreign" }],
              "measures": [],
              "dimensions": [{ "name": "status", "type": "categorical" }]
            },
            {
              "name": "customers",
              "description": "Customers",
              "node_relation": { "relation_name": "sqlsrv.dbo.customers" },
              "entities": [{ "name": "customer_id", "type": "primary" }],
              "measures": [],
              "dimensions": [{ "name": "region", "type": "categorical" }]
            }
          ],
          "metrics": [
            {
              "name": "total_revenue",
              "type": "simple",
              "type_params": {
                "expr": "amount",
                "metric_aggregation_params": { "semantic_model": "orders", "agg": "sum" }
              }
            }
          ]
        }
        """;

        // 1. Aggregation mismatch ('avg' in view vs 'sum' in manifest) at import time.
        var divergentMv = MakeOrdersMvTable(agg: "avg", expr: "wrong_col");
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), MakeCustomersTable(), divergentMv);
        var opts = Options.Create(new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value }
        });
        var catalog = new InMemorySemanticCatalog(opts);
        var importLogger = new ListLogger<DbtSemanticManifestIngestionService>();
        var ingestion = new DbtSemanticManifestIngestionService(catalog, importLogger, metaRepo, gatewayOptions: opts);

        var imported = await ingestion.ParseAndIngestAsync(manifestJson, TenantA);
        imported.MetricViewDiagnostics.ShouldNotBeNull();
        imported.MetricViewDiagnostics!.ShouldContain(d => d.Code == "METRIC_VIEW_AGGREGATION_MISMATCH");
        imported.MetricViewDiagnostics!.ShouldContain(d => d.Code == "METRIC_VIEW_EXPR_MISMATCH");
        importLogger.Messages.ShouldContain(m => m.Contains("[Warning]", StringComparison.Ordinal) && m.Contains("METRIC_VIEW_AGGREGATION_MISMATCH", StringComparison.Ordinal));

        var storedDiags = await catalog.ListMetricViewDiagnosticsAsync(TenantA);
        storedDiags.Count.ShouldBeGreaterThanOrEqualTo(2);

        // 2. At runtime, divergent view is NEVER pushed down -> logs warning & falls back to table evaluation!
        var consents = new[]
        {
            AllowTable(OrdersId, CallerSid, "order_id", "customer_id", "status", "amount"),
            AllowTable(CustomersId, CallerSid, "customer_id", "region")
        };
        var (service, _, _, svcLogs) = BuildService(imported, MakeCustomersTable(), divergentMv, consents);

        var res = await service.QueryMetricsAsync(MakeCaller(), new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));
        res.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        svcLogs.ShouldContain(m => m.Contains("[Warning]", StringComparison.Ordinal) && m.Contains("pushdown disabled", StringComparison.OrdinalIgnoreCase));
        res.Groups.Single(g => Equals(g.GroupKey["region"], "EU")).Aggregates["total_revenue"].ShouldBe(800m);

        // 3. Forcing DatabricksMetricView on a divergent view fails closed!
        var forcedEx = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(
                MakeCaller(),
                new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView }));
        forcedEx.ErrorCode.ShouldBe("SEMANTIC_BACKEND_UNAVAILABLE");

        // 4. Filter mismatch also blocks pushdown!
        var filterDivergentMv = MakeOrdersMvTable(agg: "sum", expr: "amount", viewFilter: "status = 'paid'");
        var filterManifest = BuildManifest(metricFilter: "status = 'completed'");
        var (filterSvc, _, _, _) = BuildService(filterManifest, MakeCustomersTable(), filterDivergentMv, consents);
        var filterRes = await filterSvc.QueryMetricsAsync(MakeCaller(), new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));
        filterRes.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DbtCatalogSync_LogsWarningAndEmitsSyncDiagnostic_WhenSyncedMetricViewDivergesFromManifest()
    {
        var opts = Options.Create(new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
            Dbt = new DbtOptions { ActivateNewTables = true, CreateMissingTables = true },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["dbx"] = new() { Provider = "Databricks" }
                }
            }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(BuildManifest(), TenantA);

        var dbtManifestJson = """
        {
          "metadata": { "project_name": "proj" },
          "nodes": {
            "model.proj.orders_mv": {
              "unique_id": "model.proj.orders_mv",
              "name": "orders_mv",
              "database": "dbx",
              "schema": "analytics",
              "config": { "materialized": "metric_view" },
              "meta": {
                "autheris.semantic_model": "orders",
                "autheris.count_measure": "row_count"
              },
              "columns": {
                "region": { "name": "region", "data_type": "string", "meta": { "autheris.column_role": "dimension" } },
                "total_revenue": { "name": "total_revenue", "data_type": "decimal", "meta": { "autheris.column_role": "measure", "autheris.metric": "total_revenue", "autheris.agg": "avg", "autheris.expr": "amount" } },
                "row_count": { "name": "row_count", "data_type": "bigint", "meta": { "autheris.column_role": "measure" } }
              },
              "depends_on": { "nodes": [] },
              "tags": []
            }
          },
          "sources": {}
        }
        """;

        var metaRepo = new InMemoryTableMetadataRepository();
        var syncLogger = new ListLogger<DbtMetadataIngestionService>();
        var syncService = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            metaRepo,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            gatewayOptions: opts,
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            logger: syncLogger,
            auditLog: new InMemoryAuditLogRepository(),
            semanticCatalog: catalog);

        using var ms = new MemoryStream(Encoding.UTF8.GetBytes(dbtManifestJson));
        var caller = new DbtGovernanceImportCaller(new VirtualFilterActor(new Sid("system:dbt-sync"), IsSync: true, null), TenantA, IsClusterAdmin: true);
        var syncResult = await syncService.IngestManifestStreamAsync(ms, caller, dryRun: false);

        syncResult.Success.ShouldBeTrue();
        syncResult.Warnings.ShouldContain(w => w.Contains("METRIC_VIEW_AGGREGATION_MISMATCH", StringComparison.Ordinal));
        syncLogger.Messages.ShouldContain(m => m.Contains("[Warning]", StringComparison.Ordinal) && m.Contains("METRIC_VIEW_AGGREGATION_MISMATCH", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetricScopedConsent_RlsRowFilter_MinGroupSize_AndAudit_AreIdenticalAcrossBothRoutes()
    {
        var consents = new[]
        {
            AllowMetric("total_revenue", CallerSid, rlsCol: "region", rlsVal: "EU", cols: ["customer_id", "region", "status", "amount", "total_revenue", "row_count"])
        };

        var (service, auditRepo, _, _) = BuildService(
            BuildManifest(),
            MakeCustomersTable(),
            MakeOrdersMvTable(),
            consents);

        var caller = MakeCaller();
        var tableRes = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.SqlEngine });
        var mvRes = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView });

        tableRes.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        mvRes.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);

        // MinGroupSize is 5 (never 0!) on both routes; RLS limits to EU (6 rows >= 5 -> kept; US would be 2 < 5 AND excluded by RLS).
        tableRes.MinimumGroupSize.ShouldBe(5);
        mvRes.MinimumGroupSize.ShouldBe(5);

        tableRes.Groups.ShouldHaveSingleItem();
        mvRes.Groups.ShouldHaveSingleItem();
        mvRes.Groups[0].GroupKey["region"].ShouldBe("EU");
        mvRes.Groups[0].Aggregates["total_revenue"].ShouldBe(tableRes.Groups[0].Aggregates["total_revenue"]);
        mvRes.Groups[0].Aggregates["total_revenue"].ShouldBe(800m);

        var entries = auditRepo.Entries;
        entries.ShouldContain(e => e.EventType == AuditEventTypes.MetricQuery && e.DetailsJson != null && e.DetailsJson.Contains(SemanticBackendKind.SqlEngine, StringComparison.Ordinal));
        entries.ShouldContain(e => e.EventType == AuditEventTypes.MetricQuery && e.DetailsJson != null && e.DetailsJson.Contains(SemanticBackendKind.DatabricksMetricView, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task BackingTableColumnMask_BlocksGroupingAndFiltering_OnBothRoutes()
    {
        var customersConsent = AllowTable(CustomersId, CallerSid, "customer_id", "region");
        ((List<ConsentColumnRule>)customersConsent.ColumnRules).Add(
            new ConsentColumnRule { ColumnName = "email", AccessLevel = ColumnAccessLevel.Mask });
        var consents = new[]
        {
            AllowTable(OrdersId, CallerSid, "order_id", "customer_id", "status", "amount"),
            customersConsent,
            AllowTable(OrdersMvId, CallerSid, "region", "status", "email", "total_revenue", "row_count")
        };

        // Customers table masks 'email', while orders_mv deliberately omits its own mask rule.
        var (service, _, _, _) = BuildService(
            BuildManifest(),
            MakeCustomersTable(maskEmail: true),
            MakeOrdersMvTable(includeEmailWithoutMask: true),
            consents);

        var caller = MakeCaller();
        await Should.ThrowAsync<MaskedAggregationException>(() =>
            service.QueryMetricsAsync(
                caller,
                new MetricQueryRequest(["total_revenue"], GroupBy: ["email"]) { PreferredBackend = SemanticBackendKind.SqlEngine }));

        await Should.ThrowAsync<MaskedAggregationException>(() =>
            service.QueryMetricsAsync(
                caller,
                new MetricQueryRequest(["total_revenue"], GroupBy: ["email"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView }));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitDenyOnMetricView_BlocksPushdown_AndFallsBackToTables()
    {
        var denyMv = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = OrdersMvId,
            TenantId = TenantA,
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(CallerSid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30)
        };

        var consents = new[]
        {
            AllowTable(OrdersId, CallerSid, "order_id", "customer_id", "status", "amount"),
            AllowTable(CustomersId, CallerSid, "customer_id", "region"),
            denyMv
        };

        var (service, _, _, _) = BuildService(
            BuildManifest(),
            MakeCustomersTable(),
            MakeOrdersMvTable(),
            consents);

        var res = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));
        res.Backend.ShouldBe(SemanticBackendKind.SqlEngine);

        // Explicit force of DatabricksMetricView when denied fails closed!
        await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(
                MakeCaller(),
                new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView }));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ResultCache_SeparatesSqlEngineAndMetricViewEntries_AndInvalidatesOnMetricViewMaskChange()
    {
        var gw = new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sqlsrv", ResultCacheMaxMegabytes = 16 },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["sqlsrv"] = new() { Provider = "SqlServer", ResultCacheTtlSeconds = 60 },
                    ["dbx"] = new() { Provider = "Databricks", ResultCacheTtlSeconds = 60 }
                }
            }
        };

        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-06-01T12:00:00Z"));
        var monitor = new StaticOptionsMonitor<GatewayOptions>(gw);
        var epochStore = new MutableEpochStore();
        var governance = new GovernanceEpochProvider(epochStore, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        var tableEpochs = new FakeEpochService();
        using var cache = new WebSqlResultCache(monitor, governance, tableEpochs, time);

        var consents = new[]
        {
            AllowTable(OrdersId, CallerSid, "order_id", "customer_id", "status", "amount"),
            AllowTable(CustomersId, CallerSid, "customer_id", "region")
        };

        var mvTable = MakeOrdersMvTable();
        var (service, _, metaRepo, _) = BuildService(
            BuildManifest(),
            MakeCustomersTable(),
            mvTable,
            consents,
            resultCache: cache,
            gatewayOverride: gw);

        var statuses = new List<WebSqlResultCacheStatus>();
        var cacheReq = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", o => statuses.Add(o.Status));
        var caller = MakeCaller();

        var r1 = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.SqlEngine, ResultCache = cacheReq });
        r1.Backend.ShouldBe(SemanticBackendKind.SqlEngine);

        // Requesting DatabricksMetricView MUST NOT hit the SqlEngine cache entry.
        var r2 = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView, ResultCache = cacheReq });
        r2.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        statuses.ShouldBe([
            WebSqlResultCacheStatus.Miss,
            WebSqlResultCacheStatus.Store,
            WebSqlResultCacheStatus.Miss,
            WebSqlResultCacheStatus.Store
        ]);

        // Warm hit on DatabricksMetricView.
        var r3 = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView, ResultCache = cacheReq });
        r3.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        statuses.Last().ShouldBe(WebSqlResultCacheStatus.Hit);

        // Mutating the metric view's mask metadata invalidates the cached DatabricksMetricView entry and blocks pushdown.
        var maskedMv = mvTable with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["region"] = new MaskingRule { RuleType = "REDACT", Replacement = "***" }
            }
        };
        await metaRepo.UpsertTableMetadataAsync(maskedMv);

        var forcedEx = await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(
                caller,
                new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { PreferredBackend = SemanticBackendKind.DatabricksMetricView, ResultCache = cacheReq }));
        forcedEx.ErrorCode.ShouldBe("SEMANTIC_BACKEND_UNAVAILABLE");

        // Auto routing misses any stale metric-view entry and falls back cleanly to table evaluation.
        var afterMaskFallback = await service.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]) { ResultCache = cacheReq });
        afterMaskFallback.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        statuses.Last().ShouldNotBe(WebSqlResultCacheStatus.Hit);
    }

    private sealed class StaticGovExecutor : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default)
        {
            var rows = BackingRows.Select((r, idx) => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = idx + 1,
                ["customer_id"] = idx + 100,
                ["status"] = "completed",
                ["region"] = r.Region,
                ["email"] = r.Email,
                ["amount"] = r.Amount
            }).ToList();
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(rows);
        }
    }

    private sealed class FakeMvSqlExecutor(GovernedSqlRewriter rewriter) : IGovernedSqlExecutionService
    {
        public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            var rewrite = await rewriter.RewriteCoreAsync(
                request.Sql,
                user,
                tenantId,
                request.DataSourceName,
                dmlContext: null,
                ct,
                plannedTableRead: request.PlannedTableRead,
                transport: request.Transport,
                plannedTableDecisions: request.PlannedTableDecisions,
                plannedMinGroupSize: request.PlannedMinGroupSize,
                plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent).ConfigureAwait(false);
            var sql = rewrite.Compiled.Sql;

            var filtered = BackingRows.AsEnumerable();
            if (sql.Contains("= 'EU'", StringComparison.OrdinalIgnoreCase))
            {
                filtered = filtered.Where(r => r.Region == "EU");
            }

            var outRows = new List<IReadOnlyDictionary<string, object?>>();
            foreach (var grp in filtered.GroupBy(r => r.Region))
            {
                outRows.Add(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["region"] = grp.Key,
                    ["total_revenue"] = grp.Sum(r => r.Amount),
                    ["__autheris_group_count"] = (long)grp.Count()
                });
            }

            var cols = outRows.Count > 0 ? outRows[0].Keys.ToList() : [];
            return new GovernedSqlResult(sql, cols, outRows, outRows.Count, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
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
