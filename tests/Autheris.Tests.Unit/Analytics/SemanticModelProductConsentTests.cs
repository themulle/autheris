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
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class SemanticModelProductConsentTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private const string CallerSid = "S-1-5-21-ANALYST-1";
    private const string NoGrantSid = "S-1-5-21-ANALYST-0";
    private static readonly DateTimeOffset FixedValidFrom = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset FixedValidTo = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier BaseMartId = new("analytics", "public", "sales_mart");

    private static ClaimsPrincipal MakePrincipal(string sid, TenantId? tenant = null) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", (tenant ?? TenantA).Value)
        ], "TestAuth")));

    private static TableMetadata MakeMartTable(
        bool? nonPersonal = true,
        int? minGroupSize = null,
        bool includeMaskedEmail = false)
    {
        var tableId = Guid.NewGuid();
        var cols = new List<TableColumn>
        {
            new() { TableId = tableId, ColumnName = "region", DataType = "varchar" },
            new() { TableId = tableId, ColumnName = "revenue", DataType = "decimal" },
            new() { TableId = tableId, ColumnName = "order_id", DataType = "varchar" }
        };
        var maskRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase);
        if (includeMaskedEmail)
        {
            cols.Add(new TableColumn { TableId = tableId, ColumnName = "customer_email", DataType = "varchar" });
            maskRules["customer_email"] = new MaskingRule { RuleType = "REDACT" };
        }

        var meta = new TableMetadata
        {
            Identifier = BaseMartId,
            MinGroupSize = minGroupSize,
            NonPersonal = nonPersonal,
            ColumnMaskingRules = maskRules,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSQL",
                SourceName = BaseMartId.Domain,
                SchemaName = BaseMartId.Schema,
                TableName = BaseMartId.TableName,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = DiscoveryObjectKind.Table,
                IsActive = true,
                MinGroupSize = minGroupSize,
                NonPersonal = nonPersonal ?? false
            },
            Columns = cols
        };
        return includeMaskedEmail ? meta.WithPii("customer_email") : meta;
    }

    private static DbtSemanticManifest MakeManifest() => new(
        [
            new DbtSemanticModel(
                "sales_mart",
                "Sales mart semantic model",
                "analytics.public.sales_mart",
                [new DbtEntity("order_id", "primary")],
                [
                    new DbtMeasure("total_revenue", "sum", "revenue", null),
                    new DbtMeasure("email_distinct", "count_distinct", "customer_email", null)
                ],
                [
                    new DbtDimension("region", "categorical", null),
                    new DbtDimension("customer_email", "categorical", null)
                ])
        ],
        [
            new DbtMetric(
                "net_revenue", "simple", null, "Net Revenue", null, null,
                ["region", "customer_email"], ["total_revenue"],
                new Dictionary<string, string> { ["model"] = "sales_mart" }),
            new DbtMetric(
                "unique_emails", "simple", null, "Unique Emails", null, null,
                ["region", "customer_email"], ["email_distinct"],
                new Dictionary<string, string> { ["model"] = "sales_mart" })
        ],
        "manifest-v1");

    private static Consent MakeConsent(
        TableIdentifier targetId,
        string sid,
        ConsentEffect effect,
        TenantId? tenant = null,
        params string[] clearCols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = targetId,
        TenantId = tenant ?? TenantA,
        Effect = effect,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = FixedValidFrom,
        ValidTo = FixedValidTo,
        ColumnRules = clearCols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = []
    };

    private static EffectiveProtection DefaultConfidentialProtection(
        Dictionary<string, ColumnProtection>? columns = null) =>
        new(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            null,
            ProtectionClass.Confidential,
            ProtectionClass.Confidential,
            null,
            columns ?? new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            CatalogVisibilityMode.OnRequest);

    private static async Task<Harness> BuildHarnessAsync(
        TableMetadata table,
        IReadOnlyList<Consent> consents,
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows,
        EffectiveProtection? protection = null,
        AnalyticsOptions? analyticsOptions = null)
    {
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(MakeManifest(), TenantA);

        var metaRepo = new InMemoryTableMetadataRepository(table);
        var consentRepo = new InMemoryConsentRepository([.. consents]);
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var protectionProvider = new StaticProtectionProvider(protection ?? DefaultConfidentialProtection());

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
            dataSourceExecutors: [new StaticRowsExecutor(rows)],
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

        var metricService = new SemanticMetricQueryService(
            catalog,
            aggService,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            analyticsOptions: wrappedAnalytics,
            protectionProvider: protectionProvider);

        return new Harness
        {
            MetricService = metricService,
            SqlRewriter = rewriter
        };
    }

    private static List<IReadOnlyDictionary<string, object?>> SampleRows()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (int i = 0; i < 5; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["region"] = "EU",
                ["revenue"] = 100m,
                ["order_id"] = $"E{i}",
                ["customer_email"] = $"e{i}@example.com"
            });
        }

        for (int i = 0; i < 6; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["region"] = "US",
                ["revenue"] = 50m,
                ["order_id"] = $"U{i}",
                ["customer_email"] = $"u{i}@example.com"
            });
        }

        for (int i = 0; i < 7; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["region"] = "UK",
                ["revenue"] = 80m,
                ["order_id"] = $"K{i}",
                ["customer_email"] = $"k{i}@example.com"
            });
        }

        for (int i = 0; i < 2; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["region"] = "APAC",
                ["revenue"] = 40m,
                ["order_id"] = $"A{i}",
                ["customer_email"] = $"a{i}@example.com"
            });
        }

        return rows;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticModelProductGrant_CuresMissingBaseTableConsent_WhilePreservingAggregateOnlyAndMinGroupSize()
    {
        var productGrant = MakeConsent(
            ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "sales_mart"),
            CallerSid,
            ConsentEffect.Allow,
            clearCols: ["region", "revenue", "order_id"]);

        var harness = await BuildHarnessAsync(MakeMartTable(nonPersonal: true), [productGrant], SampleRows());
        var caller = MakePrincipal(CallerSid);

        // Semantic metric query cures ConsentMissing via DataProductKind.SemanticModel product consent
        // and still enforces default k-anonymity minimum group size (5: APAC=2 suppressed, complementary EU=5 suppressed; US=6 & UK=7 survive).
        var result = await harness.MetricService.QueryMetricsAsync(
            caller,
            new MetricQueryRequest(["net_revenue"], GroupBy: ["region"]));

        result.MinimumGroupSize.ShouldBe(5);
        result.Suppressed.ShouldBeTrue();
        result.Groups.Select(g => g.GroupKey["region"]).ShouldBe(["US", "UK"], ignoreOrder: true);
        var group = result.Groups.Single(g => Equals(g.GroupKey["region"], "UK"));
        group.Aggregates["net_revenue"].ShouldBe(560m);

        // Caller without base-table consent still CANNOT read raw rows from the backing table (aggregate-only semantics).
        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            harness.SqlRewriter.RewriteCoreAsync(
                "SELECT * FROM analytics.public.sales_mart",
                caller,
                TenantA,
                "analytics",
                dmlContext: null,
                CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticModelProductGrant_NeverOverridesExplicitBaseTableDeny()
    {
        var baseDeny = MakeConsent(BaseMartId, CallerSid, ConsentEffect.Deny);
        var productGrant = MakeConsent(
            ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "sales_mart"),
            CallerSid,
            ConsentEffect.Allow,
            clearCols: ["region", "revenue"]);

        var harness = await BuildHarnessAsync(MakeMartTable(), [baseDeny, productGrant], SampleRows());

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(CallerSid),
                new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));
        ex.Message.ShouldBe("Access denied.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitDenyOnSemanticModelProduct_BlocksMetricQuery_EvenWithMetricGrant()
    {
        var productDeny = MakeConsent(
            ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "sales_mart"),
            CallerSid,
            ConsentEffect.Deny);
        var metricAllow = MakeConsent(
            new TableIdentifier("metric", "default", "metric:net_revenue"),
            CallerSid,
            ConsentEffect.Allow,
            clearCols: ["region", "revenue"]);

        var harness = await BuildHarnessAsync(MakeMartTable(), [productDeny, metricAllow], SampleRows());

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(CallerSid),
                new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));
        ex.Message.ShouldBe("Access denied.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticModelProductGrant_NeverOverridesBaseColumnMasks()
    {
        // Even though the product grant claims Clear on customer_email, the base column protection masks it.
        var productGrant = MakeConsent(
            ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "sales_mart"),
            CallerSid,
            ConsentEffect.Allow,
            clearCols: ["region", "revenue", "customer_email"]);
        var protection = DefaultConfidentialProtection(new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase)
        {
            ["customer_email"] = new ColumnProtection(ProtectionClass.Secret, "REDACT")
        });

        var harness = await BuildHarnessAsync(
            MakeMartTable(nonPersonal: false, includeMaskedEmail: true),
            [productGrant],
            SampleRows(),
            protection);

        await Should.ThrowAsync<MaskedAggregationException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(CallerSid),
                new MetricQueryRequest(["unique_emails"], GroupBy: ["region"])));

        await Should.ThrowAsync<MaskedAggregationException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(CallerSid),
                new MetricQueryRequest(["net_revenue"], GroupBy: ["customer_email"])));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticModelProductGrant_FromForeignTenant_NeverCuresLocalTenantConsentMissing()
    {
        var foreignGrant = MakeConsent(
            ProductSource.ObjectOf(TenantB, SemanticVirtualTables.Domain, "sales_mart"),
            NoGrantSid,
            ConsentEffect.Allow,
            tenant: TenantB,
            clearCols: ["region", "revenue"]);

        var harness = await BuildHarnessAsync(MakeMartTable(), [foreignGrant], SampleRows());

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            harness.MetricService.QueryMetricsAsync(
                MakePrincipal(NoGrantSid, TenantA),
                new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));
    }

    private sealed class Harness
    {
        public required SemanticMetricQueryService MetricService { get; init; }
        public required GovernedSqlRewriter SqlRewriter { get; init; }
    }

    private sealed class StaticRowsExecutor(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;
        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
            DataSourceExecutionContext context,
            CancellationToken ct = default) => Task.FromResult(rows);
    }

    private sealed class StaticProtectionProvider(EffectiveProtection protection) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(protection);
    }
}
