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
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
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

public sealed class SemanticMinGroupSizeAndAggregateOnlyTests
{
    private const string RowReaderSid = "S-1-5-21-ROW-READER";
    private const string AggOnlySid = "S-1-5-21-AGG-ONLY";
    private const string UnauthorizedSid = "S-1-5-21-NO-GRANT";

    private static readonly TableIdentifier MartTableId = new("analytics", "public", "company_product_mart");
    private static readonly TableIdentifier DimProductTableId = new("analytics", "public", "dim_products");
    private static readonly TableIdentifier ReturnsTableId = new("analytics", "public", "returns_fact");
    private static readonly TableIdentifier MetricViewTableId = new("dbx", "analytics", "sales_mv");

    private static ClaimsPrincipal MakePrincipal(string sid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst")        ], "TestAuth")));

    private static TableMetadata BuildTable(
        TableIdentifier id,
        IReadOnlyList<(string Name, string Type, MetricViewColumnRole? Role)> columns,
        bool? nonPersonal = true,
        int? minGroupSize = null,
        DiscoveryObjectKind kind = DiscoveryObjectKind.Table,
        string? mvCountMeasure = null,
        Dictionary<string, MaskingRule>? maskRules = null)
    {
        var tableGuid = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = id,
            MinGroupSize = minGroupSize,
            NonPersonal = nonPersonal,
            ColumnMaskingRules = maskRules ?? new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase),
            Table = new Table
            {
                Id = tableGuid,
                SourceType = kind == DiscoveryObjectKind.MetricView ? "Databricks" : "PostgreSQL",
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = kind,
                MetricViewCountMeasure = mvCountMeasure,
                IsActive = true,
                MinGroupSize = minGroupSize,
                NonPersonal = nonPersonal ?? false
            },
            Columns = columns.Select(c => new TableColumn { TableId = tableGuid, ColumnName = c.Name, DataType = c.Type, Role = c.Role }).ToList()
        };
    }

    private static TableMetadata MakeMartTable(bool? nonPersonal = true, int? minGroupSize = null, bool includePiiColumn = false, bool piiSpecial = false)
    {
        var cols = new List<(string, string, MetricViewColumnRole?)>
        {
            ("company_id", "varchar", null), ("period", "varchar", null), ("product_id", "varchar", null), ("revenue", "decimal", null)
        };
        if (includePiiColumn) cols.Add(("customer_email", "varchar", null));
        var meta = BuildTable(MartTableId, cols, nonPersonal, minGroupSize);
        if (!includePiiColumn)
        {
            return meta;
        }

        if (!piiSpecial)
        {
            return meta.WithPii("customer_email");
        }

        return meta with
        {
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["customer_email"] =
                [
                    new ColumnClassification
                    {
                        TableColumnId = "customer_email",
                        Code = ClassificationScopes.PiiSpecialCode,
                        Source = "test",
                        AssignedBy = "test"
                    }
                ]
            }
        };
    }

    private static TableMetadata MakeDimProductsTable(bool? nonPersonal = true, int? minGroupSize = null, bool includeMaskedSsn = false)
    {
        var cols = new List<(string, string, MetricViewColumnRole?)> { ("product_id", "varchar", null), ("category", "varchar", null) };
        var masks = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase);
        if (includeMaskedSsn)
        {
            cols.Add(("owner_ssn", "varchar", null));
            masks["owner_ssn"] = new MaskingRule { RuleType = "REDACT" };
        }

        var meta = BuildTable(DimProductTableId, cols, nonPersonal, minGroupSize, maskRules: masks);
        return includeMaskedSsn ? meta.WithPii("owner_ssn") : meta;
    }

    private static TableMetadata MakeReturnsTable(bool? nonPersonal = true, int? minGroupSize = null) =>
        BuildTable(ReturnsTableId, [("product_id", "varchar", null), ("refund_amount", "decimal", null)], nonPersonal, minGroupSize);

    private static TableMetadata MakeMetricViewTable(bool? nonPersonal = true, int? minGroupSize = null, bool includePii = false)
    {
        var cols = new List<(string, string, MetricViewColumnRole?)>
        {
            ("category", "string", MetricViewColumnRole.Dimension),
            ("mv_revenue", "decimal(18,2)", MetricViewColumnRole.Measure),
            ("row_count", "bigint", MetricViewColumnRole.Measure)
        };
        if (includePii) cols.Add(("email", "string", MetricViewColumnRole.Dimension));
        var meta = BuildTable(MetricViewTableId, cols, nonPersonal, minGroupSize, DiscoveryObjectKind.MetricView, "row_count");
        return includePii ? meta.WithPii("email") : meta;
    }

    private static Consent BuildConsent(TableIdentifier targetId, string sid, IReadOnlyList<string> clearCols, string? rowFilterCol = null, string? rowFilterVal = null) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = targetId,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(30),
        ColumnRules = clearCols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = rowFilterCol is null ? [] : [new ConsentRowFilter { ColumnName = rowFilterCol, Operator = "EQ", ValueType = "string", ValueJson = $"\"{rowFilterVal}\"" }]
    };

    private static Consent AllowTableConsent(TableIdentifier tableId, string sid, params string[] clearCols) =>
        BuildConsent(tableId, sid, clearCols);

    private static Consent AllowMetricConsent(string metricName, string sid, string? rowFilterCol = null, string? rowFilterVal = null, params string[] clearCols) =>
        BuildConsent(new TableIdentifier("metric", "default", $"metric:{metricName}"), sid, clearCols, rowFilterCol, rowFilterVal);

    private static Consent AllowSemanticObjectConsent(string modelName, string sid, params string[] clearCols) =>
        BuildConsent(SemanticVirtualTables.IdentifierFor(modelName), sid, clearCols);

    private static EffectiveProtection Protection(ProtectionClass tableClass, string? maskCategory = null) =>
        new(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            null,
            tableClass,
            tableClass,
            maskCategory,
            new Dictionary<string, ColumnProtection>(),
            CatalogVisibilityMode.OnRequest);

    private static DbtSemanticManifest BuildManifest(bool includeMetricView = false)
    {
        var mart = new DbtSemanticModel(
            "mart", "Confidential non-personal mart", "analytics.public.company_product_mart",
            Entities: [new DbtEntity("product_id", "foreign")],
            Measures: [new DbtMeasure("mart_revenue", "sum", "revenue", null)],
            Dimensions:
            [
                new DbtDimension("company_id", "categorical", null),
                new DbtDimension("period", "categorical", null)
            ]);

        var dim = new DbtSemanticModel(
            "dim_products", "Product dimension", "analytics.public.dim_products",
            Entities: [new DbtEntity("product_id", "primary")],
            Measures: [],
            Dimensions: [new DbtDimension("category", "categorical", null), new DbtDimension("owner_ssn", "categorical", null)]);

        var returns = new DbtSemanticModel(
            "returns", "Returns fact", "analytics.public.returns_fact",
            Entities: [new DbtEntity("product_id", "foreign")],
            Measures: [new DbtMeasure("refund_amount", "sum", "refund_amount", null)],
            Dimensions: []);

        var models = new List<DbtSemanticModel> { mart, dim, returns };
        var metrics = new List<DbtMetric>
        {
            new("total_mart_revenue", "simple", null, null, null, null, ["company_id", "period", "category", "owner_ssn"], ["mart_revenue"],
                new Dictionary<string, string> { ["model"] = "mart" }),
            new("net_mart_revenue", "ratio", null, null, null, null, ["company_id", "category"], ["mart_revenue", "refund_amount"],
                new Dictionary<string, string>())
        };

        if (includeMetricView)
        {
            models.Add(new DbtSemanticModel(
                "sales_mv", "Databricks metric view", "dbx.analytics.sales_mv",
                Entities: [],
                Measures:
                [
                    new DbtMeasure("mv_revenue", "sum", "mv_revenue", null),
                    new DbtMeasure("row_count", "count", "row_count", null)
                ],
                Dimensions: [new DbtDimension("category", "categorical", null)]));

            metrics.Add(new DbtMetric(
                "mv_total_revenue", "simple", null, null, null, null, ["category"], ["mv_revenue"],
                new Dictionary<string, string> { ["model"] = "sales_mv" }));
        }

        return new DbtSemanticManifest(models, metrics, "2.0");
    }

    private sealed class Harness
    {
        public required SemanticMetricQueryService MetricService { get; init; }
        public required GovernedSqlRewriter SqlRewriter { get; init; }
        public required FakeSqlExecutor SqlExecutor { get; init; }
    }

    private static async Task<Harness> BuildHarnessAsync(
        IReadOnlyList<TableMetadata> tables,
        IReadOnlyList<Consent> consents,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> martRows,
        AnalyticsOptions? analyticsOptions = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        Func<string, GovernedSqlResult>? sqlResponder = null,
        bool includeMetricView = false)
    {
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(BuildManifest(includeMetricView));

        var metaRepo = new InMemoryTableMetadataRepository(tables.ToArray());
        var consentRepo = new InMemoryConsentRepository(consents.ToArray());
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());

        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            new NullConsentCacheService(),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            protectionProvider: protectionProvider);

        var wrappedAnalytics = Options.Create(analyticsOptions ?? new AnalyticsOptions());
        var aggService = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new StaticRowsExecutor(martRows)],
            analyticsOptions: wrappedAnalytics,
            protectionProvider: protectionProvider);

        var rewriter = new GovernedSqlRewriter(
            opts,
            consentResolution: resolution,
            tableRepository: metaRepo,
            consentRepository: consentRepo,
            policyFactory: GovernedTestSupport.PolicyFactory(metaRepo),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            analyticsOptions: wrappedAnalytics,
            protectionProvider: protectionProvider,
            accessDecisionPoint: pdp);

        var sqlExec = new FakeSqlExecutor(rewriter, sqlResponder ?? DefaultSqlResponder);

        var metricService = new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            sqlExecutionService: sqlExec,
            analyticsOptions: wrappedAnalytics,
            protectionProvider: protectionProvider);

        return new Harness
        {
            MetricService = metricService,
            SqlRewriter = rewriter,
            SqlExecutor = sqlExec
        };
    }

    private static GovernedSqlResult DefaultSqlResponder(string sql) =>
        new(sql, [], [], 0, 1);

    private sealed class StaticRowsExecutor(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult(rows);
    }

    private sealed class FakeProtectionProvider(Func<TableIdentifier, EffectiveProtection> resolve) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(resolve(table));
    }

    private sealed class FakeSqlExecutor(
        GovernedSqlRewriter rewriter,
        Func<string, GovernedSqlResult> responder) : IGovernedSqlExecutionService
    {
        public List<GovernedRewrite> Rewrites { get; } = [];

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
                plannedMetricViewRowReadEquivalent: request.PlannedMetricViewRowReadEquivalent).ConfigureAwait(false);
            Rewrites.Add(rewrite);
            return responder(rewrite.Compiled.Sql);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private static List<IReadOnlyDictionary<string, object?>> ConfidentialMartRows() =>
    [
        new Dictionary<string, object?> { ["company_id"] = "Acme", ["period"] = "2026-Q1", ["product_id"] = "P1", ["revenue"] = 100m },
        new Dictionary<string, object?> { ["company_id"] = "Beta", ["period"] = "2026-Q1", ["product_id"] = "P1", ["revenue"] = 250m },
        new Dictionary<string, object?> { ["company_id"] = "Gamma", ["period"] = "2026-Q1", ["product_id"] = "P2", ["revenue"] = 400m }
    ];

    // ----------------------------------------------------------------- Path 1: Single model

    [Fact]
    public async Task SingleModel_RowReadOnConfidentialNonPersonalMart_DoesNotSuppressOneRowGroups()
    {
        var mart = MakeMartTable(nonPersonal: true);
        var consent = AllowTableConsent(MartTableId, RowReaderSid, "company_id", "period", "product_id", "revenue");
        var protection = new FakeProtectionProvider(_ => Protection(ProtectionClass.Confidential));
        var harness = await BuildHarnessAsync([mart], [consent], ConfidentialMartRows(), protectionProvider: protection);

        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(RowReaderSid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["company_id", "period"]));

        result.MinimumGroupSize.ShouldBe(1);
        result.Suppressed.ShouldBeFalse();
        result.Groups.Count.ShouldBe(3);
        result.Groups.Single(g => Equals(g.GroupKey["company_id"], "Acme")).Aggregates["total_mart_revenue"].ShouldBe(100m);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SingleModel_RowReadWithPersonalDataPii_StillEnforcesMinGroupSize()
    {
        var martWithPii = MakeMartTable(nonPersonal: false, includePiiColumn: true, piiSpecial: true);
        var consent = AllowTableConsent(MartTableId, RowReaderSid, "company_id", "period", "product_id", "revenue");
        var harness = await BuildHarnessAsync([martWithPii], [consent], ConfidentialMartRows());

        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(RowReaderSid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["company_id"]));

        result.MinimumGroupSize.ShouldBe(5);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldBeEmpty();
    }

    [Fact]
    public async Task SingleModel_AggregateOnlyCaller_EnforcesThreshold_AndLowersForConfidentialNonPersonalCatalog()
    {
        var mart = MakeMartTable(nonPersonal: true, minGroupSize: 2);
        var aggConsent = AllowMetricConsent("total_mart_revenue", AggOnlySid, clearCols: ["company_id", "period", "product_id", "revenue"]);
        var protection = new FakeProtectionProvider(_ => Protection(ProtectionClass.Confidential));

        // 1. Default (AllowCatalogLowering = false): threshold stays 5 -> 3-row group is suppressed.
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (int i = 0; i < 3; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["company_id"] = "Acme", ["period"] = "2026-Q1", ["product_id"] = "P1", ["revenue"] = 50m });
        }
        var strictHarness = await BuildHarnessAsync([mart], [aggConsent], rows, protectionProvider: protection);

        var strictResult = await strictHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["company_id"]));
        strictResult.MinimumGroupSize.ShouldBe(5);
        strictResult.Suppressed.ShouldBeTrue();
        strictResult.Groups.ShouldBeEmpty();

        // 2. AllowCatalogLowering = true on Confidential non-personal table: lowers to catalog min_group_size = 2 -> 3-row group survives!
        var loweringOpts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions
            {
                DefaultMinGroupSize = 5,
                AllowCatalogLowering = true,
                CatalogMinGroupSizeFloor = 1
            }
        };
        var loweredHarness = await BuildHarnessAsync([mart], [aggConsent], rows, loweringOpts, protectionProvider: protection);

        var loweredResult = await loweredHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["company_id"]));
        loweredResult.MinimumGroupSize.ShouldBe(2);
        loweredResult.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Catalog);
        loweredResult.Suppressed.ShouldBeFalse();
        loweredResult.Groups.ShouldHaveSingleItem().Aggregates["total_mart_revenue"].ShouldBe(150m);
    }

    // ----------------------------------------------------------------- Path 2: Star schema (joins)

    [Fact]
    public async Task StarSchema_RowReadOnAllNonPersonalTables_DoesNotSuppress_WhilePiiOnJoinedTableEnforcesThreshold()
    {
        var mart = MakeMartTable(nonPersonal: true);
        var dimClean = MakeDimProductsTable(nonPersonal: true);
        var consents = new[]
        {
            AllowTableConsent(MartTableId, RowReaderSid, "company_id", "period", "product_id", "revenue"),
            AllowTableConsent(DimProductTableId, RowReaderSid, "product_id", "category")
        };

        GovernedSqlResult Responder(string sql) => new(
            sql,
            ["category", "mart_revenue", "__autheris_group_count"],
            [
                new Dictionary<string, object?> { ["category"] = "Cloud", ["mart_revenue"] = 100m, ["__autheris_group_count"] = 1L },
                new Dictionary<string, object?> { ["category"] = "Edge", ["mart_revenue"] = 250m, ["__autheris_group_count"] = 2L }
            ],
            2, 1);

        var cleanHarness = await BuildHarnessAsync([mart, dimClean], consents, [], sqlResponder: Responder);
        var cleanResult = await cleanHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(RowReaderSid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["category"]));

        cleanResult.MinimumGroupSize.ShouldBe(1);
        cleanResult.Suppressed.ShouldBeFalse();
        cleanResult.Groups.Count.ShouldBe(2);

        // Joined dimension carries PII -> threshold 5 enforced even for row-read caller.
        var dimWithPii = MakeDimProductsTable(nonPersonal: false, includeMaskedSsn: true);
        var piiHarness = await BuildHarnessAsync([mart, dimWithPii], consents, [], sqlResponder: Responder);
        var piiResult = await piiHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(RowReaderSid),
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["category"]));

        piiResult.MinimumGroupSize.ShouldBe(5);
        piiResult.Suppressed.ShouldBeTrue();
        piiResult.Groups.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StarSchema_AggregateOnlyGrant_SucceedsThroughGovernedRewriter_EnforcesRlsAndThreshold_AndDeniesRawRows()
    {
        var mart = MakeMartTable(nonPersonal: true, minGroupSize: 2);
        var dim = MakeDimProductsTable(nonPersonal: true, minGroupSize: 2);
        var metricConsent = AllowMetricConsent(
            "total_mart_revenue",
            AggOnlySid,
            rowFilterCol: "company_id",
            rowFilterVal: "Acme",
            clearCols: ["company_id", "product_id", "revenue", "category"]);

        var opts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions
            {
                DefaultMinGroupSize = 5,
                AllowCatalogLowering = true,
                CatalogMinGroupSizeFloor = 1,
                ExposeSuppressedGroupsCount = true
            }
        };

        var harness = await BuildHarnessAsync(
            [mart, dim],
            [metricConsent],
            [],
            analyticsOptions: opts,
            protectionProvider: new FakeProtectionProvider(_ => Protection(ProtectionClass.Confidential)),
            sqlResponder: sql => new GovernedSqlResult(
                sql,
                ["category", "mart_revenue", "__autheris_group_count"],
                [
                    new Dictionary<string, object?> { ["category"] = "Cloud", ["mart_revenue"] = 300m, ["__autheris_group_count"] = 3L },
                    new Dictionary<string, object?> { ["category"] = "Niche", ["mart_revenue"] = 40m, ["__autheris_group_count"] = 1L },
                    new Dictionary<string, object?> { ["category"] = "Services", ["mart_revenue"] = 20m, ["__autheris_group_count"] = 2L }
                ],
                3, 1));

        var caller = MakePrincipal(AggOnlySid);
        var result = await harness.MetricService.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["category"]));

        result.MinimumGroupSize.ShouldBe(2);
        result.Suppressed.ShouldBeTrue();
        // Niche is below the minimum; Services (the smallest surviving group) is withheld with it so the hidden group cannot be recovered by subtraction.
        result.SuppressedGroupsCount.ShouldBe(2);
        result.Groups.ShouldHaveSingleItem();
        result.Groups[0].GroupKey["category"].ShouldBe("Cloud");
        result.Groups[0].Aggregates["total_mart_revenue"].ShouldBe(300m);

        // Compiled SQL passed through GovernedSqlRewriter with RLS predicate enforced.
        var compiledSql = harness.SqlExecutor.Rewrites.ShouldHaveSingleItem().Compiled.Sql;
        compiledSql.ShouldContain("company_id", Case.Insensitive);

        // Same aggregate-only caller cannot read raw rows over WebSQL on either joined table.
        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            harness.SqlRewriter.RewriteCoreAsync("SELECT * FROM analytics.public.company_product_mart", caller, "analytics", null, CancellationToken.None));
        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            harness.SqlRewriter.RewriteCoreAsync("SELECT * FROM analytics.public.dim_products", caller, "analytics", null, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StarSchema_CallerWithoutGrantOnJoinedDimension_IsDeniedFailClosed()
    {
        var mart = MakeMartTable(nonPersonal: true);
        var dim = MakeDimProductsTable(nonPersonal: true);
        // Caller has semantic-object consent on mart only, and NO grant on dim_products.
        var martOnlyConsent = AllowSemanticObjectConsent("mart", AggOnlySid, "company_id", "product_id", "revenue");
        var harness = await BuildHarnessAsync([mart, dim], [martOnlyConsent], []);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(AggOnlySid),
                new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["category"])));
        ex.Message.ShouldBe("Access denied.");

        // Completely unauthorized caller is also denied.
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(UnauthorizedSid),
                new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["category"])));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StarSchema_ForgedPlannedTableDecisionsWithoutPdpProvenance_IsRejectedBySqlRewriter()
    {
        var mart = MakeMartTable(nonPersonal: true);
        var dim = MakeDimProductsTable(nonPersonal: true);
        var harness = await BuildHarnessAsync([mart, dim], [], []);

        var forgedDecision = TableAccessDecision.Allowed(
            MartTableId,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["company_id"] = ColumnAccessLevel.Clear,
                ["revenue"] = ColumnAccessLevel.Clear
            });

        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            harness.SqlRewriter.RewriteCoreAsync(
                "SELECT company_id, SUM(revenue) AS total FROM analytics.public.company_product_mart GROUP BY company_id",
                MakePrincipal(UnauthorizedSid),
                "analytics",
                dmlContext: null,
                CancellationToken.None,
                plannedTableRead: true,
                plannedTableDecisions: new Dictionary<TableIdentifier, TableAccessDecision> { [MartTableId] = forgedDecision }));
    }

    // ----------------------------------------------------------------- Path 3: Multi-fact

    [Fact]
    public async Task MultiFact_RowReadVsAggregateOnly_FollowsConsistentRule()
    {
        var mart = MakeMartTable(nonPersonal: true, minGroupSize: 2);
        var dim = MakeDimProductsTable(nonPersonal: true, minGroupSize: 2);
        var returns = MakeReturnsTable(nonPersonal: true, minGroupSize: 2);

        var rowConsents = new[]
        {
            AllowTableConsent(MartTableId, RowReaderSid, "company_id", "product_id", "revenue"),
            AllowTableConsent(DimProductTableId, RowReaderSid, "product_id", "category"),
            AllowTableConsent(ReturnsTableId, RowReaderSid, "product_id", "refund_amount")
        };
        var aggConsent = AllowMetricConsent("net_mart_revenue", AggOnlySid, clearCols: ["company_id", "product_id", "revenue", "category", "refund_amount"]);

        GovernedSqlResult Responder(string sql)
        {
            if (sql.Contains("returns_fact", StringComparison.OrdinalIgnoreCase))
            {
                return new GovernedSqlResult(
                    sql,
                    ["category", "refund_amount", "__autheris_group_count"],
                    [
                        new Dictionary<string, object?> { ["category"] = "Cloud", ["refund_amount"] = 30m, ["__autheris_group_count"] = 6L },
                        new Dictionary<string, object?> { ["category"] = "Niche", ["refund_amount"] = 10m, ["__autheris_group_count"] = 2L }
                    ],
                    2, 1);
            }

            return new GovernedSqlResult(
                sql,
                ["category", "mart_revenue", "__autheris_group_count"],
                [
                    new Dictionary<string, object?> { ["category"] = "Cloud", ["mart_revenue"] = 300m, ["__autheris_group_count"] = 6L },
                    new Dictionary<string, object?> { ["category"] = "Niche", ["mart_revenue"] = 40m, ["__autheris_group_count"] = 2L }
                ],
                2, 1);
        }

        var harness = await BuildHarnessAsync([mart, dim, returns], [.. rowConsents, aggConsent], [], sqlResponder: Responder);

        // Row reader on all non-personal tables: no suppression (MinimumGroupSize = 1).
        var rowResult = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(RowReaderSid),
            new MetricQueryRequest(["net_mart_revenue"], GroupBy: ["category"]));
        rowResult.MinimumGroupSize.ShouldBe(1);
        rowResult.Suppressed.ShouldBeFalse();
        rowResult.Groups.Count.ShouldBe(2);

        // Aggregate-only caller: threshold 5 applied consistently to both fact legs.
        var aggResult = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["net_mart_revenue"], GroupBy: ["category"]));
        aggResult.MinimumGroupSize.ShouldBe(5);
        aggResult.Suppressed.ShouldBeTrue();
        // Niche is below 5; with only Cloud left the complementary rule withholds it too, so nothing is returned and the suppression is reported.
        aggResult.Groups.ShouldBeEmpty();
    }

    // ----------------------------------------------------------------- Path 4: Databricks metric view

    [Fact]
    public async Task DatabricksMetricView_EnforcesThresholdNeverZero_AndLowersConfidentialNonPersonalWhenAllowed()
    {
        var mv = MakeMetricViewTable(nonPersonal: true, minGroupSize: 2);
        var aggConsent = AllowMetricConsent("mv_total_revenue", AggOnlySid, clearCols: ["category", "mv_revenue", "row_count"]);
        var protection = new FakeProtectionProvider(_ => Protection(ProtectionClass.Confidential));

        static GovernedSqlResult MvResponder(string sql) => new(
            sql,
            ["category", "mv_revenue", "__autheris_group_count"],
            [
                new Dictionary<string, object?> { ["category"] = "Cloud", ["mv_revenue"] = 500m, ["__autheris_group_count"] = 6L },
                new Dictionary<string, object?> { ["category"] = "Small", ["mv_revenue"] = 80m, ["__autheris_group_count"] = 3L },
                new Dictionary<string, object?> { ["category"] = "Tiny", ["mv_revenue"] = 10m, ["__autheris_group_count"] = 1L },
                new Dictionary<string, object?> { ["category"] = "Mid", ["mv_revenue"] = 50m, ["__autheris_group_count"] = 5L }
            ],
            4, 1);

        // 1. Default options (AllowCatalogLowering = false): threshold is 5 (never 0), suppresses groups < 5.
        var defaultHarness = await BuildHarnessAsync(
            [mv], [aggConsent], [],
            protectionProvider: protection,
            sqlResponder: MvResponder,
            includeMetricView: true);

        var defaultResult = await defaultHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["mv_total_revenue"], GroupBy: ["category"]));
        defaultResult.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        defaultResult.MinimumGroupSize.ShouldBe(5);
        defaultResult.Suppressed.ShouldBeTrue();
        defaultResult.Groups.ShouldHaveSingleItem().GroupKey["category"].ShouldBe("Cloud");

        // 2. AllowCatalogLowering = true on Confidential non-personal metric view: lowers to catalog min_group_size = 2.
        var loweredOpts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions
            {
                DefaultMinGroupSize = 5,
                AllowCatalogLowering = true,
                CatalogMinGroupSizeFloor = 1,
                ExposeSuppressedGroupsCount = true
            }
        };
        var loweredHarness = await BuildHarnessAsync(
            [mv], [aggConsent], [],
            analyticsOptions: loweredOpts,
            protectionProvider: protection,
            sqlResponder: MvResponder,
            includeMetricView: true);

        var loweredResult = await loweredHarness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["mv_total_revenue"], GroupBy: ["category"]));
        loweredResult.MinimumGroupSize.ShouldBe(2);
        loweredResult.Metadata.MinimumGroupSizeSource.ShouldBe(MinGroupSizeSource.Catalog);
        loweredResult.Suppressed.ShouldBeTrue();
        // Tiny is below the minimum 2; Small (the smallest surviving group) is withheld with it.
        loweredResult.SuppressedGroupsCount.ShouldBe(2);
        loweredResult.Groups.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksMetricView_WithPiiColumn_DoesNotLowerBelowDefaultThreshold()
    {
        var mvWithPii = MakeMetricViewTable(nonPersonal: true, minGroupSize: 1, includePii: true);
        var aggConsent = AllowMetricConsent("mv_total_revenue", AggOnlySid, clearCols: ["category", "mv_revenue", "row_count"]);
        var opts = new AnalyticsOptions
        {
            Privacy = new AnalyticsPrivacyOptions
            {
                DefaultMinGroupSize = 5,
                AllowCatalogLowering = true,
                CatalogMinGroupSizeFloor = 1
            }
        };
        var harness = await BuildHarnessAsync(
            [mvWithPii],
            [aggConsent],
            [],
            analyticsOptions: opts,
            protectionProvider: new FakeProtectionProvider(_ => Protection(ProtectionClass.Confidential)),
            sqlResponder: sql => new GovernedSqlResult(
                sql,
                ["category", "mv_revenue", "__autheris_group_count"],
                [
                    new Dictionary<string, object?> { ["category"] = "Tiny", ["mv_revenue"] = 10m, ["__autheris_group_count"] = 1L }
                ],
                1, 1),
            includeMetricView: true);

        var result = await harness.MetricService.QueryMetricsAsync(
            MakePrincipal(AggOnlySid),
            new MetricQueryRequest(["mv_total_revenue"], GroupBy: ["category"]));

        result.MinimumGroupSize.ShouldBe(5);
        result.Suppressed.ShouldBeTrue();
        result.Groups.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StarSchema_MaskedColumnInGroupByOrFilter_ThrowsMaskedAggregationException()
    {
        var mart = MakeMartTable(nonPersonal: true, minGroupSize: 2);
        var dim = MakeDimProductsTable(nonPersonal: true, minGroupSize: 2, includeMaskedSsn: true);
        var aggConsent = AllowMetricConsent("total_mart_revenue", AggOnlySid, clearCols: ["company_id", "product_id", "revenue", "category"]);
        ((List<ConsentColumnRule>)aggConsent.ColumnRules).Add(new ConsentColumnRule { ColumnName = "owner_ssn", AccessLevel = ColumnAccessLevel.Mask });
        var harness = await BuildHarnessAsync([mart, dim], [aggConsent], []);

        var ex = await Should.ThrowAsync<MaskedAggregationException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(AggOnlySid),
                new MetricQueryRequest(["total_mart_revenue"], GroupBy: ["owner_ssn"])));
        ex.ErrorCode.ShouldBe(MaskedAggregationException.ErrorCodeConst);
    }
}
