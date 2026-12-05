namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class SemanticMetricViewDiscoveryPaginationTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string CallerSid = "S-1-5-21-MV-PAGE-1";
    private static readonly TableIdentifier OrdersId = new("sqlsrv", "dbo", "orders");
    private static readonly TableIdentifier OrdersMvId = new("zzdbx", "analytics", "orders_mv");
    private static readonly DateTimeOffset ValidFrom = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset ValidTo = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly List<(string Region, string Status, decimal Amount)> Rows =
    [
        ("EU", "A", 100m),
        ("EU", "A", 110m),
        ("EU", "A", 120m),
        ("EU", "A", 130m),
        ("EU", "A", 140m),
        ("EU", "B", 200m),
        ("EU", "B", 210m),
        ("EU", "B", 220m),
        ("EU", "B", 230m),
        ("EU", "B", 240m),
        ("EU", "C", 300m),
        ("EU", "C", 310m),
        ("EU", "C", 320m),
        ("EU", "C", 330m),
        ("EU", "C", 340m)
    ];

    [Fact]
    public async Task ReverseLookup_DiscoversMatchingMetricViewBeyondFirstMaxLimitPage()
    {
        var manifest = BuildSingleMetricManifest(declaredMetricView: null);
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), MakeOrdersMvTable(OrdersMvId, semanticModel: "orders"));
        AddDummyTables(metaRepo, count: CatalogTableQuery.MaxLimit + 50, namePrefix: "filler_tbl_");

        var countingRepo = new CountingTableMetadataRepository(metaRepo);
        var service = await BuildServiceAsync(manifest, countingRepo, OrdersMvId);

        var res = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));

        res.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        res.Groups.ShouldHaveSingleItem();
        res.Groups[0].GroupKey["region"].ShouldBe("EU");
        countingRepo.QueryTablesCalls.ShouldBe(2);
    }

    [Fact]
    public async Task DeclaredTargetPrefixLookup_DiscoversMatchingMetricViewBeyondFirstMaxLimitPage()
    {
        // Unqualified target skips CandidateIdentifiers point lookups and exercises NamePrefix continuation paging.
        var mvId = new TableIdentifier("zzdbx", "analytics", "orders_mv_target");
        var manifest = BuildSingleMetricManifest(declaredMetricView: "orders_mv_target");
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), MakeOrdersMvTable(mvId, semanticModel: "orders"));
        // Seed > MaxLimit non-MetricView tables matching the same NamePrefix so the real MetricView sits on page 2.
        AddDummyTables(metaRepo, count: CatalogTableQuery.MaxLimit + 35, namePrefix: "orders_mv_target_");

        var countingRepo = new CountingTableMetadataRepository(metaRepo);
        var service = await BuildServiceAsync(manifest, countingRepo, mvId);

        var res = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["total_revenue"], GroupBy: ["region"]));

        res.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        res.Groups.ShouldHaveSingleItem();
        countingRepo.QueryTablesCalls.ShouldBe(2);
        countingRepo.ObservedQueries.ShouldAllBe(q => q.NamePrefix == "orders_mv_target");
    }

    [Fact]
    public async Task MultiFilterGroupQuery_CachesMetricViewDiscoveryPerRequest_AndRefreshesAcrossRequests()
    {
        var manifest = BuildMultiFilterGroupManifest(declaredMetricView: null);
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), MakeOrdersMvTable(OrdersMvId, semanticModel: "orders"));
        AddDummyTables(metaRepo, count: CatalogTableQuery.MaxLimit + 20, namePrefix: "filler_tbl_");

        var countingRepo = new CountingTableMetadataRepository(metaRepo);
        var service = await BuildServiceAsync(manifest, countingRepo, OrdersMvId);

        // 3 metrics with distinct metric filters produce 3 filter groups; catalog scan (2 pages) must happen ONCE, not 3x.
        var res1 = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["rev_a", "rev_b", "rev_c"], GroupBy: ["region"]));

        res1.Groups.ShouldHaveSingleItem();
        res1.Groups[0].Aggregates["rev_a"].ShouldBe(600m);
        res1.Groups[0].Aggregates["rev_b"].ShouldBe(1100m);
        res1.Groups[0].Aggregates["rev_c"].ShouldBe(1600m);
        int callsAfterFirstQuery = countingRepo.QueryTablesCalls;
        callsAfterFirstQuery.ShouldBe(2);

        // A second independent QueryMetricsAsync call on the same service instance refreshes from the repository.
        var res2 = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["rev_a", "rev_b", "rev_c"], GroupBy: ["region"]));

        res2.Groups.ShouldHaveSingleItem();
        countingRepo.QueryTablesCalls.ShouldBe(callsAfterFirstQuery * 2);
    }

    [Fact]
    public async Task MultiFilterGroupQuery_DeclaredTargetPrefixLookup_CachesPerRequestAcrossFilterGroups()
    {
        var mvId = new TableIdentifier("zzdbx", "analytics", "orders_mv_target");
        var manifest = BuildMultiFilterGroupManifest(declaredMetricView: "orders_mv_target");
        var metaRepo = new InMemoryTableMetadataRepository(MakeOrdersTable(), MakeOrdersMvTable(mvId, semanticModel: "orders"));
        AddDummyTables(metaRepo, count: CatalogTableQuery.MaxLimit + 15, namePrefix: "orders_mv_target_");

        var countingRepo = new CountingTableMetadataRepository(metaRepo);
        var service = await BuildServiceAsync(manifest, countingRepo, mvId);

        var res = await service.QueryMetricsAsync(
            MakeCaller(),
            new MetricQueryRequest(["rev_a", "rev_b", "rev_c"], GroupBy: ["region"]));

        res.Groups.ShouldHaveSingleItem();
        countingRepo.QueryTablesCalls.ShouldBe(2);
    }

    private static ClaimsPrincipal MakeCaller() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, CallerSid),
            new Claim(ClaimTypes.Name, CallerSid),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", TenantA.Value)
        ], "TestAuth")));

    private static void AddDummyTables(InMemoryTableMetadataRepository repo, int count, string namePrefix)
    {
        for (int i = 0; i < count; i++)
        {
            var id = new TableIdentifier("aaa", "public", $"{namePrefix}{i:D4}");
            repo.Add(new TableMetadata
            {
                Identifier = id,
                NonPersonal = true,
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    SourceType = "PostgreSQL",
                    SourceName = id.Domain,
                    SchemaName = id.Schema,
                    TableName = id.TableName,
                    IsActive = true,
                    NonPersonal = true,
                    ObjectKind = DiscoveryObjectKind.Table
                },
                Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
            });
        }
    }

    private static TableMetadata MakeOrdersTable() => new()
    {
        Identifier = OrdersId,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "SqlServer",
            SourceName = OrdersId.Domain,
            SchemaName = OrdersId.Schema,
            TableName = OrdersId.TableName,
            IsActive = true,
            NonPersonal = true,
            ObjectKind = DiscoveryObjectKind.Table
        },
        Columns =
        [
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "status", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "decimal(18,2)" }
        ]
    };

    private static TableMetadata MakeOrdersMvTable(TableIdentifier id, string semanticModel) => new()
    {
        Identifier = id,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "Databricks",
            SourceName = id.Domain,
            SchemaName = id.Schema,
            TableName = id.TableName,
            IsActive = true,
            NonPersonal = true,
            ObjectKind = DiscoveryObjectKind.MetricView,
            MetricViewCountMeasure = "row_count",
            SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["semantic_model"] = semanticModel
            }
        },
        Columns =
        [
            new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new TableColumn { ColumnName = "status", DataType = "string", Role = MetricViewColumnRole.Dimension },
            new TableColumn
            {
                ColumnName = "total_revenue",
                DataType = "decimal(18,2)",
                Role = MetricViewColumnRole.Measure,
                Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["autheris.metric"] = "total_revenue",
                    ["autheris.agg"] = "sum",
                    ["autheris.expr"] = "amount"
                }
            },
            new TableColumn { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
        ]
    };

    private static DbtSemanticManifest BuildSingleMetricManifest(string? declaredMetricView)
    {
        var modelMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(declaredMetricView))
        {
            modelMeta["metric_view"] = declaredMetricView;
        }

        return new DbtSemanticManifest(
            [
                new DbtSemanticModel(
                    "orders",
                    "Orders",
                    "sqlsrv.dbo.orders",
                    [],
                    [new DbtMeasure("revenue", "sum", "amount", null)],
                    [new DbtDimension("region", "categorical", null), new DbtDimension("status", "categorical", null)],
                    Meta: modelMeta)
            ],
            [
                new DbtMetric(
                    "total_revenue",
                    "simple",
                    null,
                    "Total Revenue",
                    null,
                    null,
                    ["region", "status"],
                    ["revenue"],
                    new Dictionary<string, string> { ["model"] = "orders" })
            ],
            "1.12");
    }

    private static DbtSemanticManifest BuildMultiFilterGroupManifest(string? declaredMetricView)
    {
        var modelMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(declaredMetricView))
        {
            modelMeta["metric_view"] = declaredMetricView;
        }

        return new DbtSemanticManifest(
            [
                new DbtSemanticModel(
                    "orders",
                    "Orders",
                    "sqlsrv.dbo.orders",
                    [],
                    [new DbtMeasure("revenue", "sum", "amount", null)],
                    [new DbtDimension("region", "categorical", null), new DbtDimension("status", "categorical", null)],
                    Meta: modelMeta)
            ],
            [
                new DbtMetric(
                    "rev_a", "simple", null, "Rev A", "status = 'A'", null,
                    ["region", "status"], ["revenue"],
                    new Dictionary<string, string> { ["model"] = "orders" }),
                new DbtMetric(
                    "rev_b", "simple", null, "Rev B", "status = 'B'", null,
                    ["region", "status"], ["revenue"],
                    new Dictionary<string, string> { ["model"] = "orders" }),
                new DbtMetric(
                    "rev_c", "simple", null, "Rev C", "status = 'C'", null,
                    ["region", "status"], ["revenue"],
                    new Dictionary<string, string> { ["model"] = "orders" })
            ],
            "1.12");
    }

    private static async Task<SemanticMetricQueryService> BuildServiceAsync(
        DbtSemanticManifest manifest,
        ITableMetadataRepository metaRepo,
        TableIdentifier mvId)
    {
        var opts = Options.Create(new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sqlsrv" }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(manifest, TenantA);

        var consents = new[]
        {
            AllowTable(OrdersId, "region", "status", "amount"),
            AllowTable(mvId, "region", "status", "total_revenue", "row_count")
        };
        var consentRepo = new InMemoryConsentRepository(consents);
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            NullConsentCacheService.Instance,
            typedPolicies: GovernedTestSupport.TypedPolicies());

        var analyticsOpts = Options.Create(new AnalyticsOptions());
        var aggService = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new StaticOrdersExecutor()],
            analyticsOptions: analyticsOpts);

        var rewriter = new GovernedSqlRewriter(
            opts,
            consentResolution: resolution,
            tableRepository: metaRepo,
            consentRepository: consentRepo,
            policyFactory: GovernedTestSupport.PolicyFactory(metaRepo),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            analyticsOptions: analyticsOpts,
            accessDecisionPoint: pdp);

        return new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            sqlExecutionService: new FakeMvExecutor(rewriter),
            analyticsOptions: analyticsOpts);
    }

    private static Consent AllowTable(TableIdentifier id, params string[] cols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = id,
        TenantId = TenantA,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(CallerSid),
        ValidFrom = ValidFrom,
        ValidTo = ValidTo,
        ColumnRules = cols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
    };

    private sealed class CountingTableMetadataRepository(InMemoryTableMetadataRepository inner) : ITableMetadataRepository
    {
        private int _queryTablesCalls;
        private readonly List<CatalogTableQuery> _queries = [];

        public int QueryTablesCalls => Volatile.Read(ref _queryTablesCalls);
        public IReadOnlyList<CatalogTableQuery> ObservedQueries => _queries;

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            inner.GetTableMetadataAsync(table, ct);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            inner.GetAllTablesAsync(ct);

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _queryTablesCalls);
            lock (_queries)
            {
                _queries.Add(query);
            }

            return inner.QueryTablesAsync(query, ct);
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            inner.UpsertTableMetadataAsync(metadata, ct);

        public Task<IReadOnlyList<CatalogTableUpsertResult>> UpsertTableMetadataBatchAsync(IReadOnlyList<TableMetadata> batch, CancellationToken ct = default) =>
            inner.UpsertTableMetadataBatchAsync(batch, ct);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            inner.ReplaceTableKeyDefinitionAsync(table, primaryKey, indexes, primaryKeyDirections, ct);
    }

    private sealed class StaticOrdersExecutor : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
            DataSourceExecutionContext context,
            CancellationToken ct = default)
        {
            var list = Rows.Select(r => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
            {
                ["region"] = r.Region,
                ["status"] = r.Status,
                ["amount"] = r.Amount
            }).ToList();
            return Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(list);
        }
    }

    private sealed class FakeMvExecutor(GovernedSqlRewriter rewriter) : IGovernedSqlExecutionService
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

            var filtered = Rows.AsEnumerable();
            if (rewrite.Compiled.Sql.Contains("'A'", StringComparison.Ordinal))
            {
                filtered = filtered.Where(r => r.Status == "A");
            }
            else if (rewrite.Compiled.Sql.Contains("'B'", StringComparison.Ordinal))
            {
                filtered = filtered.Where(r => r.Status == "B");
            }
            else if (rewrite.Compiled.Sql.Contains("'C'", StringComparison.Ordinal))
            {
                filtered = filtered.Where(r => r.Status == "C");
            }

            var filteredList = filtered.ToList();
            var outRows = new List<IReadOnlyDictionary<string, object?>>
            {
                new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["region"] = "EU",
                    ["total_revenue"] = filteredList.Sum(r => r.Amount),
                    ["__autheris_group_count"] = (long)filteredList.Count
                }
            };
            return new GovernedSqlResult(rewrite.Compiled.Sql, ["region", "total_revenue", "__autheris_group_count"], outRows, outRows.Count, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
    }
}
