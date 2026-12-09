namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Products;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// MCP <c>query_metrics</c> reaches the same access and metric-resolution result as the REST/WebSQL metric query for the same caller:
/// semantic-object (product) and metric consents and owner grants open it, an explicit Deny closes it, ratio and derived metrics compute
/// through their input metrics, and a metric the caller may not use is answered exactly like an unknown metric.
/// </summary>
public sealed class McpQueryMetricsAccessParityTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string CallerSid = "S-1-5-21-ANALYST-1";
    private const string OwnerGroupSid = "S-1-5-21-1004336348-1177238915-682003330-1512";
    private static readonly DateTimeOffset ValidFrom = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset ValidTo = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TableIdentifier BaseMart = new("analytics", "public", "sales_mart");
    private static readonly TableIdentifier ProductObject = ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "sales_mart");

    private sealed class NoDemo : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private static TableMetadata MartTable()
    {
        var tableId = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = BaseMart,
            NonPersonal = true,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSQL",
                SourceName = BaseMart.Domain,
                SchemaName = BaseMart.Schema,
                TableName = BaseMart.TableName,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = DiscoveryObjectKind.Table,
                IsActive = true,
                NonPersonal = true
            },
            Columns =
            [
                new() { TableId = tableId, ColumnName = "region", DataType = "varchar" },
                new() { TableId = tableId, ColumnName = "revenue", DataType = "decimal" },
                new() { TableId = tableId, ColumnName = "order_id", DataType = "varchar" }
            ]
        };
    }

    private static DbtSemanticManifest Manifest()
    {
        var meta = new Dictionary<string, string> { ["model"] = "sales_mart" };
        return new DbtSemanticManifest(
            [
                new DbtSemanticModel(
                    "sales_mart",
                    "Sales mart",
                    "analytics.public.sales_mart",
                    [new DbtEntity("order_id", "primary")],
                    [
                        new DbtMeasure("total_revenue", "sum", "revenue", null),
                        new DbtMeasure("order_cnt", "count", "order_id", null)
                    ],
                    [new DbtDimension("region", "categorical", null)])
            ],
            [
                new DbtMetric("net_revenue", "simple", null, "Net Revenue", null, null, ["region"], ["total_revenue"], meta),
                new DbtMetric("order_count", "simple", null, "Orders", null, null, ["region"], ["order_cnt"], meta),
                new DbtMetric(
                    "revenue_per_order", "ratio", null, "Revenue per order", null, null, ["region"], [], new Dictionary<string, string>(),
                    Numerator: new DbtMetricInput("net_revenue"),
                    Denominator: new DbtMetricInput("order_count")),
                new DbtMetric(
                    "revenue_doubled", "derived", null, "Revenue doubled", null, "net_revenue * 2", ["region"], [], new Dictionary<string, string>(),
                    InputMetrics: [new DbtMetricInput("net_revenue")])
            ],
            "manifest-v1");
    }

    private static List<IReadOnlyDictionary<string, object?>> Rows()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (var i = 0; i < 10; i++)
        {
            rows.Add(new Dictionary<string, object?> { ["region"] = "EU", ["revenue"] = 100m, ["order_id"] = $"E{i}" });
            rows.Add(new Dictionary<string, object?> { ["region"] = "US", ["revenue"] = 50m, ["order_id"] = $"U{i}" });
        }

        return rows;
    }

    private static Consent Grant(TableIdentifier target, ConsentEffect effect, string sid = CallerSid, GranteeType granteeType = GranteeType.User, ConsentGrantSource? source = null)
    {
        return new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = target,
            TenantId = TenantA,
            Effect = effect,
            GranteeType = granteeType,
            GranteeSid = new Sid(sid),
            ValidFrom = ValidFrom,
            ValidTo = ValidTo,
            ColumnRules = effect == ConsentEffect.Allow
                ? new[] { "region", "revenue", "order_id" }.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList()
                : [],
            RowFilters = [],
            GrantSource = source ?? ConsentGrantSource.ConsentRequest
        };
    }

    private static TableIdentifier MetricObject(string metric) => new("metric", "default", $"metric:{metric}");

    private sealed class Harness
    {
        public required SemanticMetricQueryService MetricService { get; init; }
        public required AiDataGuardrailService Guardrail { get; init; }
        public required McpSessionContext Session { get; init; }

        public ClaimsPrincipal Caller => McpToolExecutionHandler.BuildUserPrincipal(Session, TimeProvider.System);

        public Task<MetricQueryResult> RestAsync(params string[] metrics) =>
            MetricService.QueryMetricsAsync(Caller, new MetricQueryRequest(metrics));

        public ValueTask<McpToolCallResult> McpAsync(params string[] metrics) =>
            Guardrail.ExecuteToolWithGuardrailAsync(
                new McpToolCallRequest(McpSemanticTools.QueryMetrics, JsonSerializer.Serialize(new { metrics })),
                Session);
    }

    /// <summary>Runs query_metrics through the real metric service, as the MCP executor does.</summary>
    private sealed class MetricToolExecutor(ISemanticMetricQueryService service) : IMcpQueryExecutor
    {
        public Task<string> ExecuteOperationAsync(McpToolDefinition tool, string argumentsJson, McpSessionContext sessionContext, CancellationToken cancellationToken = default) =>
            McpSemanticTools.ExecuteQueryMetricsAsync(
                service, McpToolExecutionHandler.BuildUserPrincipal(sessionContext, TimeProvider.System), argumentsJson, ct: cancellationToken);
    }

    private sealed class StaticRowsExecutor(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult(rows);
    }

    private sealed class StaticProtectionProvider(EffectiveProtection protection) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(protection);
    }

    private static async Task<Harness> BuildAsync(IReadOnlyList<Consent> consents, IReadOnlyList<string>? groupSids = null)
    {
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" },
            Mcp = new McpOptions { Enabled = true }
        });

        var catalog = new InMemorySemanticCatalog(opts);
        await catalog.RegisterManifestAsync(Manifest(), TenantA);

        var metaRepo = new InMemoryTableMetadataRepository(MartTable());
        var consentRepo = new InMemoryConsentRepository([.. consents]);
        var auditRepo = new InMemoryAuditLogRepository();
        var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
        var protectionProvider = new StaticProtectionProvider(new EffectiveProtection(
            new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            null,
            ProtectionClass.Confidential,
            ProtectionClass.Confidential,
            null,
            new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            CatalogVisibilityMode.OnRequest));

        var pdp = new AccessDecisionPoint(
            opts,
            resolution,
            consentRepo,
            new NullConsentCacheService(),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            protectionProvider: protectionProvider);

        var analytics = Options.Create(new AnalyticsOptions());
        var aggregation = new GovernedAggregationService(
            metaRepo,
            auditRepo,
            pdp,
            dataSourceExecutors: [new StaticRowsExecutor(Rows())],
            analyticsOptions: analytics,
            protectionProvider: protectionProvider);

        var metricService = new SemanticMetricQueryService(
            catalog,
            aggregation,
            metaRepo,
            auditRepo,
            pdp,
            consentRepository: consentRepo,
            gatewayOptions: opts,
            analyticsOptions: analytics,
            protectionProvider: protectionProvider);

        var guardrail = new AiDataGuardrailService(
            new McpToolRegistry(opts, new NoDemo()),
            opts,
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: new MetricToolExecutor(metricService),
            decisionPoint: pdp,
            tableMetadataRepository: metaRepo,
            semanticCatalog: catalog,
            semanticMetricAccess: metricService);

        var session = new McpSessionContext(
            "s1", "agent", TenantA.Value!, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            UserSid: CallerSid, Roles: ["Analyst"], GroupSids: groupSids);

        return new Harness { MetricService = metricService, Guardrail = guardrail, Session = session };
    }

    private static decimal McpTotal(McpToolCallResult result, string metric)
    {
        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        using var doc = JsonDocument.Parse(result.ContentJson);
        var group = doc.RootElement.GetProperty("groups").EnumerateArray().Single();
        return group.GetProperty("aggregates").GetProperty(metric).GetDecimal();
    }

    private static decimal RestTotal(MetricQueryResult result, string metric) =>
        Convert.ToDecimal(result.Groups.Single().Aggregates[metric], System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>What the caller sees for a metric that does not exist: the reference answer of every denial.</summary>
    private static async Task<McpToolCallResult> UnknownMetricAnswerAsync(Harness harness) => await harness.McpAsync("no_such_metric");

    private static async Task AssertDeniedLikeRestAndLikeUnknownAsync(Harness harness, params string[] metrics)
    {
        var rest = await Should.ThrowAsync<GatewayForbiddenException>(() => harness.RestAsync(metrics));
        rest.Message.ShouldBe("Access denied.");

        var mcp = await harness.McpAsync(metrics);
        var unknown = await UnknownMetricAnswerAsync(harness);
        mcp.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(mcp).ShouldBe(McpErrorCodes.MetricNotFound);
        mcp.ContentJson.ShouldBe(unknown.ContentJson);
        mcp.ErrorMessage.ShouldBe(unknown.ErrorMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductConsentOnly_OpensMcpQueryMetrics_LikeRest()
    {
        var harness = await BuildAsync([Grant(ProductObject, ConsentEffect.Allow)]);

        var rest = await harness.RestAsync("net_revenue");
        var mcp = await harness.McpAsync("net_revenue");

        McpTotal(mcp, "net_revenue").ShouldBe(RestTotal(rest, "net_revenue"));
        RestTotal(rest, "net_revenue").ShouldBe(1500m);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetricConsentOnly_OpensMcpQueryMetrics_LikeRest()
    {
        var harness = await BuildAsync([Grant(MetricObject("net_revenue"), ConsentEffect.Allow)]);

        var rest = await harness.RestAsync("net_revenue");
        var mcp = await harness.McpAsync("net_revenue");

        McpTotal(mcp, "net_revenue").ShouldBe(RestTotal(rest, "net_revenue"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetricConsent_DoesNotOpenAnotherMetric_OverMcp()
    {
        var harness = await BuildAsync([Grant(MetricObject("net_revenue"), ConsentEffect.Allow)]);

        await AssertDeniedLikeRestAndLikeUnknownAsync(harness, "order_count");
        await AssertDeniedLikeRestAndLikeUnknownAsync(harness, "net_revenue", "order_count");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OwnerGrantOnTheProduct_OpensMcpQueryMetrics_LikeRest()
    {
        var ownerGrant = Grant(ProductObject, ConsentEffect.Allow, OwnerGroupSid, GranteeType.Group, ConsentGrantSource.Owner);
        var harness = await BuildAsync([ownerGrant], groupSids: [OwnerGroupSid]);

        var rest = await harness.RestAsync("net_revenue");
        var mcp = await harness.McpAsync("net_revenue");

        McpTotal(mcp, "net_revenue").ShouldBe(RestTotal(rest, "net_revenue"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NoConsent_DeniesMcpQueryMetrics_LikeRest_AndLikeAnUnknownMetric()
    {
        var harness = await BuildAsync([]);

        await AssertDeniedLikeRestAndLikeUnknownAsync(harness, "net_revenue");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ExplicitMetricDeny_WinsOverProductConsent_OnMcpLikeRest()
    {
        var harness = await BuildAsync(
        [
            Grant(ProductObject, ConsentEffect.Allow),
            Grant(MetricObject("net_revenue"), ConsentEffect.Deny)
        ]);

        await AssertDeniedLikeRestAndLikeUnknownAsync(harness, "net_revenue");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("revenue_per_order", 75)]
    [InlineData("revenue_doubled", 3000)]
    public async Task RatioAndDerivedMetrics_ComputeOverMcp_LikeRest(string metric, int expected)
    {
        var harness = await BuildAsync([Grant(BaseMart, ConsentEffect.Allow)]);

        var rest = await harness.RestAsync(metric);
        var mcp = await harness.McpAsync(metric);

        RestTotal(rest, metric).ShouldBe(expected);
        McpTotal(mcp, metric).ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RatioMetric_MixedWithSimpleMetric_ComputesOverMcp()
    {
        var harness = await BuildAsync([Grant(ProductObject, ConsentEffect.Allow)]);

        var mcp = await harness.McpAsync("net_revenue", "revenue_per_order");

        McpTotal(mcp, "net_revenue").ShouldBe(1500m);
        McpTotal(mcp, "revenue_per_order").ShouldBe(75m);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("revenue_per_order", "order_count")]
    [InlineData("revenue_doubled", "net_revenue")]
    public async Task DeniedInputMetric_DeniesRatioAndDerived_WithoutLeaking(string metric, string deniedInput)
    {
        // Table access alone would allow the computation; the explicit Deny on an input metric must not be bypassed through a metric
        // that is built on it, and the answer must not reveal that the metric exists.
        var harness = await BuildAsync(
        [
            Grant(BaseMart, ConsentEffect.Allow),
            Grant(MetricObject(deniedInput), ConsentEffect.Deny)
        ]);

        await AssertDeniedLikeRestAndLikeUnknownAsync(harness, metric);
    }
}
