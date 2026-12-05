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
using Autheris.Application.Governance.Caching;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SemanticMetricQuerySecurityFindingsTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string CallerSid = "S-1-5-21-SEC-METRIC-1";
    private const string ApproverSid = "S-1-5-21-APPROVER-1";
    private static readonly TableIdentifier OrdersId = new("analytics", "public", "orders");
    private static readonly TableIdentifier CustomersId = new("analytics", "public", "customers");
    private static readonly TableIdentifier OrdersMvId = new("dbx", "analytics", "orders_mv");
    private static readonly DateTimeOffset ValidFrom = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset ValidTo = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    [Trait("Category", "Security")]
    public async Task HitLStepUp_WhereClause_And_ParameterChange_InvalidatesApprovedTicket()
    {
        var fx = await StepUpHarness.CreateAsync();

        var qBase = new MetricQueryRequest(
            ["net_revenue"],
            GroupBy: ["region"],
            Where: new TableFilterClause(
                "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1",
                new Dictionary<string, object?> { ["@__gql_tf_0"] = "EU", ["@__gql_tf_1"] = 100 },
                ["region", "amount"])
            {
                TrinoSqlFactory = _ => "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1"
            });

        // 1. Missing ticket -> STEP_UP_REQUIRED challenge
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qBase));
        await fx.ApproveAsync(challenge.TicketId);

        // 2. Replay ticket with altered WHERE predicate -> ACCESS_DENIED
        var qDifferentPredicate = qBase with
        {
            Where = new TableFilterClause(
                "\"region\" <> @__gql_tf_0 AND \"amount\" >= @__gql_tf_1",
                new Dictionary<string, object?> { ["@__gql_tf_0"] = "EU", ["@__gql_tf_1"] = 100 },
                ["region", "amount"])
            {
                TrinoSqlFactory = _ => "\"region\" <> @__gql_tf_0 AND \"amount\" >= @__gql_tf_1"
            }
        };
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qDifferentPredicate, challenge.TicketId));

        // 3. Running altered WHERE without ticket issues a distinct challenge rather than reusing Q's approval
        var differentChallenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qDifferentPredicate));
        differentChallenge.TicketId.ShouldNotBe(challenge.TicketId);

        // 4. Replay ticket with identical predicate but altered parameter value -> ACCESS_DENIED
        var qDifferentParamValue = qBase with
        {
            Where = new TableFilterClause(
                "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1",
                new Dictionary<string, object?> { ["@__gql_tf_0"] = "US", ["@__gql_tf_1"] = 100 },
                ["region", "amount"])
            {
                TrinoSqlFactory = _ => "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1"
            }
        };
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qDifferentParamValue, challenge.TicketId));

        // 5. Replay ticket with identical predicate and parameter name but different parameter CLR type (int 100 vs string "100") -> ACCESS_DENIED
        var qDifferentParamType = qBase with
        {
            Where = new TableFilterClause(
                "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1",
                new Dictionary<string, object?> { ["@__gql_tf_0"] = "EU", ["@__gql_tf_1"] = "100" },
                ["region", "amount"])
            {
                TrinoSqlFactory = _ => "\"region\" = @__gql_tf_0 AND \"amount\" >= @__gql_tf_1"
            }
        };
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qDifferentParamType, challenge.TicketId));

        // 6. Original query with the approved ticket succeeds (and consumes the single-use ticket)
        var res = await fx.QueryAsync(qBase, challenge.TicketId);
        res.Groups.ShouldHaveSingleItem();
        res.Groups[0].GroupKey["region"].ShouldBe("EU");

        // 7. Replay of consumed ticket fails closed
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qBase, challenge.TicketId));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HitLStepUp_TypedWhere_OrderBy_And_PreferredBackend_AreBoundToApproval()
    {
        var fx = await StepUpHarness.CreateAsync();

        // A. TypedWhere mutations (value, operator, caseInsensitive, IN list item)
        var qTyped = new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])
        {
            TypedWhere = new TreeComparison("region", TreeFilterOperator.Eq, "EU")
        };
        var typedChallenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qTyped));
        await fx.ApproveAsync(typedChallenge.TicketId);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qTyped with { TypedWhere = new TreeComparison("region", TreeFilterOperator.Eq, "US") }, typedChallenge.TicketId));
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qTyped with { TypedWhere = new TreeComparison("region", TreeFilterOperator.Neq, "EU") }, typedChallenge.TicketId));
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qTyped with { TypedWhere = new TreeComparison("region", TreeFilterOperator.Eq, "EU") { CaseInsensitive = true } }, typedChallenge.TicketId));

        var typedChallengeWithoutTicket = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qTyped with { TypedWhere = new TreeComparison("region", TreeFilterOperator.In, new[] { "EU", "US" }) }));
        typedChallengeWithoutTicket.TicketId.ShouldNotBe(typedChallenge.TicketId);

        var typedOk = await fx.QueryAsync(qTyped, typedChallenge.TicketId);
        typedOk.Groups.ShouldHaveSingleItem();

        // B. OrderBy mutations (direction change and removal)
        var qOrder = new MetricQueryRequest(
            ["net_revenue"],
            GroupBy: ["region"],
            OrderBy: [new TableOrderBy("region", Descending: false)]);
        var orderChallenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qOrder));
        await fx.ApproveAsync(orderChallenge.TicketId);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qOrder with { OrderBy = [new TableOrderBy("region", Descending: true)] }, orderChallenge.TicketId));
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qOrder with { OrderBy = null }, orderChallenge.TicketId));

        var orderOk = await fx.QueryAsync(qOrder, orderChallenge.TicketId);
        orderOk.Groups.Count.ShouldBe(2);

        // C. PreferredBackend mutations (sql_engine vs databricks_metric_view vs auto)
        var qBackend = new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])
        {
            PreferredBackend = SemanticBackendKind.SqlEngine
        };
        var backendChallenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.QueryAsync(qBackend));
        await fx.ApproveAsync(backendChallenge.TicketId);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qBackend with { PreferredBackend = SemanticBackendKind.DatabricksMetricView }, backendChallenge.TicketId));
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            fx.QueryAsync(qBackend with { PreferredBackend = null }, backendChallenge.TicketId));

        var backendOk = await fx.QueryAsync(qBackend, backendChallenge.TicketId);
        backendOk.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableAllow_WithSemanticObjectDeny_DeniesWithGatewayForbiddenException()
    {
        var consents = new[]
        {
            MakeConsent(OrdersId, ConsentEffect.Allow, "region", "amount", "order_id"),
            MakeConsent(SemanticVirtualTables.IdentifierFor(TenantA, "orders"), ConsentEffect.Deny)
        };
        var (service, auditRepo) = await ConsentHarness.CreateAsync(consents);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.QueryMetricsAsync(MakePrincipal(CallerSid), new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));

        ex.Message.ShouldBe(SemanticMetricQueryService.DeniedMessage);
        auditRepo.Entries.ShouldContain(e => e.EventType == AuditEventTypes.MetricQuery && e.Decision == "DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableAllow_WithSemanticModelProductDeny_DeniesWithGatewayForbiddenException()
    {
        var consents = new[]
        {
            MakeConsent(OrdersId, ConsentEffect.Allow, "region", "amount", "order_id"),
            MakeConsent(ProductSource.ObjectOf(TenantA, SemanticVirtualTables.Domain, "orders"), ConsentEffect.Deny)
        };
        var (service, _) = await ConsentHarness.CreateAsync(consents);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.QueryMetricsAsync(MakePrincipal(CallerSid), new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));

        ex.Message.ShouldBe(SemanticMetricQueryService.DeniedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableAllow_WithMetricDeny_DeniesWithGatewayForbiddenException()
    {
        var consents = new[]
        {
            MakeConsent(OrdersId, ConsentEffect.Allow, "region", "amount", "order_id"),
            MakeConsent(new TableIdentifier("metric", "default", "metric:net_revenue"), ConsentEffect.Deny)
        };
        var (service, _) = await ConsentHarness.CreateAsync(consents);

        var exSingle = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.QueryMetricsAsync(MakePrincipal(CallerSid), new MetricQueryRequest(["net_revenue"], GroupBy: ["region"])));
        exSingle.Message.ShouldBe(SemanticMetricQueryService.DeniedMessage);

        // Multi-metric query where the first metric has no explicit metric consent and the second metric is explicitly denied.
        var exMulti = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.QueryMetricsAsync(MakePrincipal(CallerSid), new MetricQueryRequest(["order_count", "net_revenue"], GroupBy: ["region"])));
        exMulti.Message.ShouldBe(SemanticMetricQueryService.DeniedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableAllow_MultiModelJoin_WithJoinedModelSemanticObjectDeny_DeniesWithGatewayForbiddenException()
    {
        var consents = new[]
        {
            MakeConsent(OrdersId, ConsentEffect.Allow, "order_id", "customer_id", "amount"),
            MakeConsent(CustomersId, ConsentEffect.Allow, "customer_id", "customer_tier"),
            MakeConsent(SemanticVirtualTables.IdentifierFor(TenantA, "customers"), ConsentEffect.Deny)
        };
        var (service, _) = await ConsentHarness.CreateAsync(consents, includeCustomersJoin: true);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() =>
            service.QueryMetricsAsync(MakePrincipal(CallerSid), new MetricQueryRequest(["joined_revenue"], GroupBy: ["customer_tier"])));

        ex.Message.ShouldBe(SemanticMetricQueryService.DeniedMessage);
    }

    private static ClaimsPrincipal MakePrincipal(string sid, params string[] scopes)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new(ClaimTypes.Name, sid),
            new("tenant_id", TenantA.Value)
        };
        if (scopes.Length > 0)
        {
            claims.Add(new Claim("scope", string.Join(' ', scopes)));
        }

        return PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")));
    }

    private static Consent MakeConsent(TableIdentifier target, ConsentEffect effect, params string[] clearCols) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = target,
        TenantId = TenantA,
        Effect = effect,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(CallerSid),
        ValidFrom = ValidFrom,
        ValidTo = ValidTo,
        ColumnRules = clearCols.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList(),
        RowFilters = []
    };

    private static TableMetadata MakeOrdersTable() => new()
    {
        Identifier = OrdersId,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "PostgreSQL",
            SourceName = OrdersId.Domain,
            SchemaName = OrdersId.Schema,
            TableName = OrdersId.TableName,
            DataSourceType = DataSourceType.Sql,
            ObjectKind = DiscoveryObjectKind.Table,
            IsActive = true,
            NonPersonal = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "order_id", DataType = "varchar" },
            new TableColumn { ColumnName = "customer_id", DataType = "varchar" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" }
        ]
    };

    private static TableMetadata MakeCustomersTable() => new()
    {
        Identifier = CustomersId,
        NonPersonal = true,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "PostgreSQL",
            SourceName = CustomersId.Domain,
            SchemaName = CustomersId.Schema,
            TableName = CustomersId.TableName,
            DataSourceType = DataSourceType.Sql,
            ObjectKind = DiscoveryObjectKind.Table,
            IsActive = true,
            NonPersonal = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "customer_id", DataType = "varchar" },
            new TableColumn { ColumnName = "customer_tier", DataType = "varchar" }
        ]
    };

    private static DbtSemanticManifest MakeManifest() => new(
        [
            new DbtSemanticModel(
                "orders",
                "Orders",
                "analytics.public.orders",
                [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
                [
                    new DbtMeasure("total_revenue", "sum", "amount", null),
                    new DbtMeasure("orders_cnt", "count", "1", null)
                ],
                [new DbtDimension("region", "categorical", null)]),
            new DbtSemanticModel(
                "customers",
                "Customers",
                "analytics.public.customers",
                [new DbtEntity("customer_id", "primary")],
                [],
                [new DbtDimension("customer_tier", "categorical", null)])
        ],
        [
            new DbtMetric(
                "net_revenue", "simple", null, "Net Revenue", null, null,
                ["region"], ["total_revenue"],
                new Dictionary<string, string> { ["model"] = "orders" }),
            new DbtMetric(
                "order_count", "simple", null, "Order Count", null, null,
                ["region"], ["orders_cnt"],
                new Dictionary<string, string> { ["model"] = "orders" }),
            new DbtMetric(
                "joined_revenue", "simple", null, "Joined Revenue", null, null,
                ["customer_tier"], ["total_revenue"],
                new Dictionary<string, string> { ["model"] = "orders" })
        ],
        "v1");

    private static List<IReadOnlyDictionary<string, object?>> SampleOrderRows()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        for (int i = 0; i < 6; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["order_id"] = $"E{i}",
                ["customer_id"] = $"C{i}",
                ["region"] = "EU",
                ["amount"] = 100m
            });
        }

        for (int i = 0; i < 6; i++)
        {
            rows.Add(new Dictionary<string, object?>
            {
                ["order_id"] = $"U{i}",
                ["customer_id"] = $"D{i}",
                ["region"] = "US",
                ["amount"] = 50m
            });
        }

        return rows;
    }

    private sealed class ConsentHarness
    {
        public static async Task<(SemanticMetricQueryService Service, InMemoryAuditLogRepository AuditRepo)> CreateAsync(
            Consent[] consents,
            bool includeCustomersJoin = false)
        {
            var opts = Options.Create(new GatewayOptions
            {
                Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
                WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" }
            });
            var catalog = new InMemorySemanticCatalog(opts);
            await catalog.RegisterManifestAsync(MakeManifest(), TenantA);

            var orders = MakeOrdersTable();
            var metaRepo = includeCustomersJoin
                ? new InMemoryTableMetadataRepository(orders, MakeCustomersTable())
                : new InMemoryTableMetadataRepository(orders);
            var consentRepo = new InMemoryConsentRepository(consents);
            var auditRepo = new InMemoryAuditLogRepository();
            var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
            var protectionProvider = new StaticProtectionMap();
            protectionProvider.Classes[OrdersId] = ProtectionClass.Confidential;
            protectionProvider.Classes[CustomersId] = ProtectionClass.Confidential;

            var pdp = new AccessDecisionPoint(
                opts,
                resolution,
                consentRepo,
                NullConsentCacheService.Instance,
                typedPolicies: GovernedTestSupport.TypedPolicies(),
                protectionProvider: protectionProvider);

            var analyticsOpts = Options.Create(new AnalyticsOptions());
            var aggService = new GovernedAggregationService(
                metaRepo,
                auditRepo,
                pdp,
                dataSourceExecutors: [new StaticRowsExecutor(SampleOrderRows())],
                analyticsOptions: analyticsOpts,
                protectionProvider: protectionProvider);

            var service = new SemanticMetricQueryService(
                catalog,
                aggService,
                metaRepo,
                auditRepo,
                pdp,
                consentRepository: consentRepo,
                gatewayOptions: opts,
                analyticsOptions: analyticsOpts,
                protectionProvider: protectionProvider);

            return (service, auditRepo);
        }
    }

    private sealed class StepUpHarness
    {
        private readonly IOptions<GatewayOptions> _opts;
        private readonly InMemorySemanticCatalog _catalog;
        private readonly GovernedAggregationService _aggService;
        private readonly InMemoryTableMetadataRepository _metaRepo;
        private readonly InMemoryAuditLogRepository _auditRepo;
        private readonly AccessDecisionPoint _pdp;
        private readonly InMemoryConsentRepository _consentRepo;
        private readonly HitLStepUpApprovalService _approvalService;
        private readonly StaticProtectionMap _protectionProvider;
        private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
        private readonly ClaimsPrincipal _caller = MakePrincipal(CallerSid, "Agent.Read");

        private StepUpHarness(
            IOptions<GatewayOptions> opts,
            InMemorySemanticCatalog catalog,
            GovernedAggregationService aggService,
            InMemoryTableMetadataRepository metaRepo,
            InMemoryAuditLogRepository auditRepo,
            AccessDecisionPoint pdp,
            InMemoryConsentRepository consentRepo,
            HitLStepUpApprovalService approvalService,
            StaticProtectionMap protectionProvider)
        {
            _opts = opts;
            _catalog = catalog;
            _aggService = aggService;
            _metaRepo = metaRepo;
            _auditRepo = auditRepo;
            _pdp = pdp;
            _consentRepo = consentRepo;
            _approvalService = approvalService;
            _protectionProvider = protectionProvider;
        }

        public static async Task<StepUpHarness> CreateAsync()
        {
            var opts = Options.Create(new GatewayOptions
            {
                Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
                WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "analytics" },
                HitLStepUp = new HitLStepUpOptions
                {
                    Enabled = true,
                    ApprovalTimeoutSeconds = 120,
                    RequireDifferentApprover = true,
                    RequireTotp2Fa = false
                },
                DataMasking = new DataMaskingOptions
                {
                    HmacSecretKeyVaultRef = "kv://hitl-test-key"
                }
            });

            var catalog = new InMemorySemanticCatalog(opts);
            await catalog.RegisterManifestAsync(MakeManifest(), TenantA);

            var orders = MakeOrdersTable();
            var mv = new TableMetadata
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
                    SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["semantic_model"] = "orders" }
                },
                Columns =
                [
                    new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                    new TableColumn
                    {
                        ColumnName = "net_revenue",
                        DataType = "decimal(18,2)",
                        Role = MetricViewColumnRole.Measure,
                        Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                        {
                            ["autheris.metric"] = "net_revenue",
                            ["autheris.agg"] = "sum",
                            ["autheris.expr"] = "amount"
                        }
                    },
                    new TableColumn { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
                ]
            };

            var metaRepo = new InMemoryTableMetadataRepository(orders, mv);
            var consentRepo = new InMemoryConsentRepository(
                MakeConsent(OrdersId, ConsentEffect.Allow, "order_id", "customer_id", "region", "amount"),
                MakeConsent(OrdersMvId, ConsentEffect.Allow, "region", "net_revenue", "row_count"));
            var auditRepo = new InMemoryAuditLogRepository();
            var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
            var vault = new InMemoryKeyVaultSecretProvider("hitl-stepup-test-hmac-key-at-least-32-bytes-long!!");
            var protectionProvider = new StaticProtectionMap();
            protectionProvider.Classes[OrdersId] = ProtectionClass.Secret;
            protectionProvider.Classes[OrdersMvId] = ProtectionClass.Secret;

            var time = new FakeTimeProvider(new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero));
            var approvalService = new HitLStepUpApprovalService(
                opts,
                NullLogger<HitLStepUpApprovalService>.Instance,
                environment: new TestHostEnvironment("Production"),
                secretProvider: vault,
                timeProvider: time);

            var pdp = new AccessDecisionPoint(
                opts,
                resolution,
                consentRepo,
                NullConsentCacheService.Instance,
                typedPolicies: GovernedTestSupport.TypedPolicies(opts, vault),
                restrictedScopes: RestrictedScopePolicy.Default,
                protectionProvider: protectionProvider,
                timeProvider: time);

            var analyticsOpts = Options.Create(new AnalyticsOptions());
            var aggService = new GovernedAggregationService(
                metaRepo,
                auditRepo,
                pdp,
                dataSourceExecutors: [new StaticRowsExecutor(SampleOrderRows())],
                analyticsOptions: analyticsOpts,
                protectionProvider: protectionProvider);

            return new StepUpHarness(opts, catalog, aggService, metaRepo, auditRepo, pdp, consentRepo, approvalService, protectionProvider);
        }

        public Task<HitLApprovalResult> ApproveAsync(string ticketId) =>
            _approvalService.ApproveStepUpRequestAsync(
                ticketId,
                new HitLApproverContext(ApproverSid, [ApproverSid], TenantA.Value, IsCrossTenantAdmin: false));

        public Task<MetricQueryResult> QueryAsync(MetricQueryRequest request, string? ticketId = null)
        {
            var ticketCtx = new HitLStepUpTicketContext();
            if (!string.IsNullOrWhiteSpace(ticketId))
            {
                ticketCtx.SetSuppliedTicketId(ticketId);
            }

            var enforcer = new HitLStepUpEnforcer(
                _opts,
                _approvalService,
                RestrictedScopePolicy.Default,
                _protectionProvider,
                _metaRepo,
                ticketCtx,
                logger: NullLogger<HitLStepUpEnforcer>.Instance);

            var service = new SemanticMetricQueryService(
                _catalog,
                _aggService,
                _metaRepo,
                _auditRepo,
                _pdp,
                consentRepository: _consentRepo,
                gatewayOptions: _opts,
                analyticsOptions: Options.Create(new AnalyticsOptions()),
                protectionProvider: _protectionProvider,
                timeProvider: _timeProvider,
                hitlStepUpEnforcer: enforcer);

            return service.QueryMetricsAsync(_caller, request);
        }
    }

    private sealed class StaticRowsExecutor(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows) : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
            DataSourceExecutionContext context,
            CancellationToken ct = default) => Task.FromResult(rows);
    }

    private sealed class StaticProtectionMap : IProtectionSnapshotProvider
    {
        public Dictionary<TableIdentifier, ProtectionClass> Classes { get; } = new();

        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default)
        {
            var cls = Classes.TryGetValue(table, out var found) ? found : ProtectionClass.Confidential;
            return ValueTask.FromResult(new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
                null,
                cls,
                cls,
                null,
                new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
                CatalogVisibilityMode.OnRequest));
        }
    }
}
