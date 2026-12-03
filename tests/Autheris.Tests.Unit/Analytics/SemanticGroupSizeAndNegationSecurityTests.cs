namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SemanticGroupSizeAndNegationSecurityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string RowReaderSid = "S-1-5-21-ROW-READER";

    private static readonly TableIdentifier OrdersTableId = new("analytics", "public", "orders_fact");
    private static readonly TableIdentifier CustomersTableId = new("analytics", "public", "customers_dim");

    private static ClaimsPrincipal MakePrincipal(string sid = RowReaderSid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", TenantA.Value)
        ], "TestAuth")));

    private static TableMetadata MakeOrdersTable(bool? nonPersonal = true, int? minGroupSize = null) => new()
    {
        Identifier = OrdersTableId,
        MinGroupSize = minGroupSize,
        NonPersonal = nonPersonal,
        PrimaryKeyColumns = ["order_id"],
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "PostgreSQL",
            SourceName = OrdersTableId.Domain,
            SchemaName = OrdersTableId.Schema,
            TableName = OrdersTableId.TableName,
            DataSourceType = DataSourceType.Sql,
            ObjectKind = DiscoveryObjectKind.Table,
            IsActive = true,
            MinGroupSize = minGroupSize,
            NonPersonal = nonPersonal ?? false
        },
        Columns =
        [
            new TableColumn { ColumnName = "order_id", DataType = "int" },
            new TableColumn { ColumnName = "customer_id", DataType = "int" },
            new TableColumn { ColumnName = "status", DataType = "varchar" },
            new TableColumn { ColumnName = "region_code", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" }
        ]
    };

    private static TableMetadata MakeCustomersTable(bool? nonPersonal = true, int? minGroupSize = null) => new()
    {
        Identifier = CustomersTableId,
        MinGroupSize = minGroupSize,
        NonPersonal = nonPersonal,
        PrimaryKeyColumns = ["customer_id"],
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "PostgreSQL",
            SourceName = CustomersTableId.Domain,
            SchemaName = CustomersTableId.Schema,
            TableName = CustomersTableId.TableName,
            DataSourceType = DataSourceType.Sql,
            ObjectKind = DiscoveryObjectKind.Table,
            IsActive = true,
            MinGroupSize = minGroupSize,
            NonPersonal = nonPersonal ?? false
        },
        Columns =
        [
            new TableColumn { ColumnName = "customer_id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "tier", DataType = "varchar" }
        ]
    };

    private static Consent AllowTableConsent(TableIdentifier tableId, params string[] clearCols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = tableId,
        TenantId = TenantA,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(RowReaderSid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = clearCols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = []
    };

    private static DbtSemanticManifest BuildManifest(int? metricMinGroupSize = null, int? measureMinGroupSize = null)
    {
        var orders = new DbtSemanticModel(
            "orders",
            "Orders fact",
            "analytics.public.orders_fact",
            Entities:
            [
                new DbtEntity("order_id", "primary"),
                new DbtEntity("customer_id", "foreign")
            ],
            Measures:
            [
                new DbtMeasure("revenue", "sum", "amount", null, null, measureMinGroupSize)
            ],
            Dimensions:
            [
                new DbtDimension("status", "categorical", null),
                new DbtDimension("region_expr", "categorical", null, Expr: "UPPER(region_code)")
            ]);

        var customers = new DbtSemanticModel(
            "customers",
            "Customers dim",
            "analytics.public.customers_dim",
            Entities: [new DbtEntity("customer_id", "primary")],
            Measures: [],
            Dimensions:
            [
                new DbtDimension("region", "categorical", null),
                new DbtDimension("tier", "categorical", null)
            ]);

        var metrics = new List<DbtMetric>
        {
            new(
                "total_revenue",
                "simple",
                null,
                null,
                null,
                null,
                ["status", "region", "tier", "region_expr"],
                ["revenue"],
                new Dictionary<string, string> { ["model"] = "orders" },
                MinGroupSize: metricMinGroupSize)
        };

        return new DbtSemanticManifest([orders, customers], metrics, "2.0");
    }

    private static async Task<Harness> BuildHarnessAsync(
        IReadOnlyList<TableMetadata> tables,
        IReadOnlyList<Consent> consents,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> singleTableRows,
        AnalyticsOptions? analyticsOptions = null,
        int? metricMinGroupSize = null,
        int? measureMinGroupSize = null,
        Func<string, GovernedSqlResult>? sqlResponder = null)
    {
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(BuildManifest(metricMinGroupSize, measureMinGroupSize), TenantA);

        var metaRepo = new InMemoryTableMetadataRepository(tables.ToArray());
        var consentRepo = new InMemoryConsentRepository(consents.ToArray());
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());

        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            new NullConsentCacheService(),
            typedPolicies: GovernedTestSupport.TypedPolicies());

        var wrappedAnalytics = Options.Create(analyticsOptions ?? new AnalyticsOptions());
        var aggService = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new StaticRowsExecutor(singleTableRows)],
            analyticsOptions: wrappedAnalytics);

        var sqlExec = new CountingSqlExecutor(sqlResponder ?? (sql => new GovernedSqlResult(sql, [], [], 0, 1)));

        var metricService = new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            sqlExecutionService: sqlExec,
            analyticsOptions: wrappedAnalytics);

        return new Harness
        {
            MetricService = metricService,
            SqlExecutor = sqlExec
        };
    }

    private static List<IReadOnlyDictionary<string, object?>> SizeOneAndLargeRows()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["order_id"] = 1, ["customer_id"] = 10, ["status"] = "SMALL", ["region_code"] = "eu", ["amount"] = 10m }
        };

        for (int i = 0; i < 11; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["order_id"] = 100 + i, ["customer_id"] = 200 + i, ["status"] = "MEDIUM", ["region_code"] = "uk", ["amount"] = 15m });
        }

        for (int i = 0; i < 15; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["order_id"] = 300 + i, ["customer_id"] = 400 + i, ["status"] = "LARGE", ["region_code"] = "us", ["amount"] = 20m });
        }

        return rows;
    }

    // ----------------------------------------------------------------- Finding 1: Row-read bypass floors

    [Fact]
    public async Task RowRead_NonPersonalTable_WithExplicitTableMinimumGroupSizes_EnforcesOperatorFloorAndSuppressesSizeOne()
    {
        var orders = MakeOrdersTable(nonPersonal: true);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");
        var opts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = 2 },
            TableMinimumGroupSizes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
            {
                ["analytics.public.orders_fact"] = 4
            }
        };

        var harness = await BuildHarnessAsync([orders], [consent], SizeOneAndLargeRows(), analyticsOptions: opts);
        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(4);
        result.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Operator);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey["status"], "SMALL"));
        result.Groups.ShouldContain(g => Equals(g.GroupKey["status"], "LARGE"));
    }

    [Fact]
    public async Task RowRead_NonPersonalTable_WithDatasetMinGroupSize_EnforcesDatasetFloorAndSuppressesSizeOne()
    {
        var orders = MakeOrdersTable(nonPersonal: true);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");
        var opts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions
            {
                DefaultMinGroupSize = 2,
                Datasets = new Dictionary<string, DatasetPrivacyOverrideOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["analytics.public.orders_fact"] = new() { MinGroupSize = 7 }
                }
            }
        };

        var harness = await BuildHarnessAsync([orders], [consent], SizeOneAndLargeRows(), analyticsOptions: opts);
        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(7);
        result.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Operator);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey["status"], "SMALL"));
        result.Groups.ShouldContain(g => Equals(g.GroupKey["status"], "LARGE"));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(3)]
    public async Task RowRead_NonPersonalTable_WithMetricMinGroupSize_EnforcesMetricFloorAndSuppressesSizeOne(int metricMinGroupSize)
    {
        var orders = MakeOrdersTable(nonPersonal: true);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");

        var harness = await BuildHarnessAsync(
            [orders],
            [consent],
            SizeOneAndLargeRows(),
            metricMinGroupSize: metricMinGroupSize);

        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(metricMinGroupSize);
        result.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Request);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey["status"], "SMALL"));
        result.Groups.ShouldContain(g => Equals(g.GroupKey["status"], "LARGE"));
    }

    [Fact]
    public async Task RowRead_NonPersonalTable_WithCatalogRaise_EnforcesCatalogFloorAndSuppressesSizeOne()
    {
        var orders = MakeOrdersTable(nonPersonal: true, minGroupSize: 6);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");

        var harness = await BuildHarnessAsync([orders], [consent], SizeOneAndLargeRows());
        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(6);
        result.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Catalog);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey["status"], "SMALL"));
        result.Groups.ShouldContain(g => Equals(g.GroupKey["status"], "LARGE"));
    }

    [Fact]
    public async Task RowRead_UnknownNonPersonalNull_DoesNotLowerImplicitDefaultBelowFive()
    {
        var orders = MakeOrdersTable(nonPersonal: null);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");

        var harness = await BuildHarnessAsync([orders], [consent], SizeOneAndLargeRows());
        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(5);
        result.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Default);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldNotContain(g => Equals(g.GroupKey["status"], "SMALL"));
        result.Groups.ShouldContain(g => Equals(g.GroupKey["status"], "LARGE"));
    }

    [Fact]
    public async Task RowRead_TrueNonPersonalWithoutExplicitFloors_StillLowersImplicitDefaultToOne()
    {
        var orders = MakeOrdersTable(nonPersonal: true);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");

        var harness = await BuildHarnessAsync([orders], [consent], SizeOneAndLargeRows());
        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["status"]));

        result.MinimumGroupSize.ShouldBe(1);
        result.Suppressed.ShouldBeFalse();
        result.Groups.Count.ShouldBe(3);
    }

    // ----------------------------------------------------------------- Finding 2: Negated/isolating filter guard on join & expression paths

    [Theory]
    [InlineData("customer_id <> 7")]
    [InlineData("status != 'CANCELLED'")]
    [InlineData("tier NOT IN ('Gold', 'Platinum')")]
    public async Task StarSchemaJoin_NegatedFilterOnNonGroupedColumn_WhenMinGroupSizeAboveOne_ThrowsAggregationFilterRejected(string predicate)
    {
        var orders = MakeOrdersTable(nonPersonal: false);
        var customers = MakeCustomersTable(nonPersonal: false);
        var consents = new[]
        {
            AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount"),
            AllowTableConsent(CustomersTableId, "customer_id", "region", "tier")
        };

        var harness = await BuildHarnessAsync([orders, customers], consents, []);

        var ex = await Should.ThrowAsync<AggregationFilterRejectedException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(),
                new MetricQueryRequest(
                    ["total_revenue"],
                    GroupBy: ["region"],
                    Where: new TableFilterClause(predicate, new Dictionary<string, object?>(), []))));

        ex.ErrorCode.ShouldBe("AGG_NEGATED_FILTER_REJECTED");
        harness.SqlExecutor.ExecutionCount.ShouldBe(0);
    }

    [Fact]
    public async Task SingleModelWithNonPlainDimensionExpression_NegatedFilterOnNonGroupedColumn_ThrowsAggregationFilterRejected()
    {
        var orders = MakeOrdersTable(nonPersonal: false);
        var consent = AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount");
        var harness = await BuildHarnessAsync([orders], [consent], []);

        var ex = await Should.ThrowAsync<AggregationFilterRejectedException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(),
                new MetricQueryRequest(
                    ["total_revenue"],
                    GroupBy: ["region_expr"],
                    Where: new TableFilterClause("status <> 'CANCELLED'", new Dictionary<string, object?>(), ["status"]))));

        ex.ErrorCode.ShouldBe("AGG_NEGATED_FILTER_REJECTED");
        harness.SqlExecutor.ExecutionCount.ShouldBe(0);
    }

    [Fact]
    public async Task StarSchemaJoin_IsolatingEqualityOnPrimaryKey_WhenMinGroupSizeAboveOne_ThrowsAggregationFilterRejected()
    {
        var orders = MakeOrdersTable(nonPersonal: false);
        var customers = MakeCustomersTable(nonPersonal: false);
        var consents = new[]
        {
            AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount"),
            AllowTableConsent(CustomersTableId, "customer_id", "region", "tier")
        };

        var harness = await BuildHarnessAsync([orders, customers], consents, []);

        await Should.ThrowAsync<AggregationFilterRejectedException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(),
                new MetricQueryRequest(
                    ["total_revenue"],
                    GroupBy: ["region"],
                    Where: new TableFilterClause("customer_id = 7", new Dictionary<string, object?>(), ["customer_id"]))));

        harness.SqlExecutor.ExecutionCount.ShouldBe(0);
    }

    [Fact]
    public async Task StarSchemaJoin_NegatedFilterOnGroupedColumn_AndWhenMinGroupSizeIsOne_Allowed()
    {
        var orders = MakeOrdersTable(nonPersonal: false);
        var customers = MakeCustomersTable(nonPersonal: false);
        var consents = new[]
        {
            AllowTableConsent(OrdersTableId, "order_id", "customer_id", "status", "region_code", "amount"),
            AllowTableConsent(CustomersTableId, "customer_id", "region", "tier")
        };

        var harness = await BuildHarnessAsync(
            [orders, customers],
            consents,
            [],
            sqlResponder: sql => new GovernedSqlResult(
                sql,
                ["region", "revenue", "__autheris_group_count"],
                [new Dictionary<string, object?> { ["region"] = "APAC", ["revenue"] = 100m, ["__autheris_group_count"] = 6L }],
                1,
                1));

        // Negation on the grouped dimension 'region' is safe and allowed even with k > 1.
        var groupedResult = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(
                ["total_revenue"],
                GroupBy: ["region"],
                Where: new TableFilterClause("region <> 'EU'", new Dictionary<string, object?>(), ["region"])));

        groupedResult.Groups.ShouldHaveSingleItem().GroupKey["region"].ShouldBe("APAC");

        // When non-personal row-read lowers k to 1, non-grouped negation is allowed.
        var cleanOrders = MakeOrdersTable(nonPersonal: true);
        var cleanCustomers = MakeCustomersTable(nonPersonal: true);
        var cleanHarness = await BuildHarnessAsync(
            [cleanOrders, cleanCustomers],
            consents,
            [],
            sqlResponder: sql => new GovernedSqlResult(
                sql,
                ["region", "revenue", "__autheris_group_count"],
                [new Dictionary<string, object?> { ["region"] = "APAC", ["revenue"] = 100m, ["__autheris_group_count"] = 1L }],
                1,
                1));

        var rowReadResult = await cleanHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(),
            new MetricQueryRequest(
                ["total_revenue"],
                GroupBy: ["region"],
                Where: new TableFilterClause("customer_id <> 7", new Dictionary<string, object?>(), ["customer_id"])));

        rowReadResult.MinimumGroupSize.ShouldBe(1);
        rowReadResult.Groups.ShouldHaveSingleItem();
    }

    private sealed class Harness
    {
        public required SemanticMetricQueryService MetricService { get; init; }
        public required CountingSqlExecutor SqlExecutor { get; init; }
    }

    private sealed class StaticRowsExecutor(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult(rows);
    }

    private sealed class CountingSqlExecutor(Func<string, GovernedSqlResult> responder) : IGovernedSqlExecutionService
    {
        public int ExecutionCount { get; private set; }
        public List<string> CapturedSqls { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            ExecutionCount++;
            CapturedSqls.Add(request.Sql);
            return Task.FromResult(responder(request.Sql));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
    }
}
