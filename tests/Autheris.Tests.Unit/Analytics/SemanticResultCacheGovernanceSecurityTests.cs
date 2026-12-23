namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.DataSources;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql.ResultCache;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Security and governance verification for semantic WebSQL result caching (#1386, #1163):
/// a hit skips only source execution and never skips authentication, consent, row rules, masks, limits, or audit.
/// </summary>
public sealed class SemanticResultCacheGovernanceSecurityTests
{
    private static readonly TableIdentifier OrdersTable = new("sales_db", "dbo", "orders");
    private static readonly TableIdentifier CustomersTable = new("crm_db", "dbo", "customers");
    private const string RevenueSql = "SELECT region, total_revenue FROM semantic.metrics GROUP BY region";

    [Fact]
    [Trait("Category", "Security")]
    public async Task RevokedGrant_RefusedOnNextRequest_EvenWhenCachedEntryExists()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);

        var first = await harness.ExecuteAsync(RevenueSql);
        first.Result.RowCount.ShouldBe(2);
        first.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(1);

        // Confirm entry is warm and hits before revocation.
        var warm = await harness.ExecuteAsync(RevenueSql);
        warm.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        harness.Backend.CallCount.ShouldBe(1);

        // Revoke caller's grant (without even needing an epoch bump, PDP denies immediately).
        harness.Pdp.DenyAll = true;
        harness.AuditEntries.Clear();

        await Should.ThrowAsync<WebSqlTableDeniedException>(() => harness.ExecuteAsync(RevenueSql));

        harness.Backend.CallCount.ShouldBe(1);
        harness.AuditEntries.ShouldContain(e => e.EventType == AuditEventTypes.MetricQuery && e.Decision == "DENY");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangedRowRule_NeverServesPreChangeCachedEntry()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);
        harness.Pdp.RowFilterSql = "region = 'EU'";

        var first = await harness.ExecuteAsync(RevenueSql);
        first.Result.Rows.Select(r => r["region"]).ShouldBe(["EU"]);
        first.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(1);

        // Change caller row rule without bumping epoch: policy fingerprint in cache key still forces re-execution.
        harness.Pdp.RowFilterSql = "region = 'US'";

        var second = await harness.ExecuteAsync(RevenueSql);
        second.Result.Rows.Select(r => r["region"]).ShouldBe(["US"]);
        second.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(2);

        // Add mandatory virtual filter predicate: must also miss pre-change entry.
        harness.Pdp.MandatoryPredicateSql = "tenant_flag = 1";

        var third = await harness.ExecuteAsync(RevenueSql);
        third.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ChangedColumnMask_NeverServesPreChangeCachedEntry_AndEnforcesMaskedAggregation()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);

        var first = await harness.ExecuteAsync(RevenueSql);
        first.Result.RowCount.ShouldBe(2);
        first.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(1);

        // Change 'amount' column from Clear to Mask: must never serve cached rows and must fail with MaskedAggregationException.
        harness.Pdp.ColumnAccess["amount"] = ColumnAccessLevel.Mask;

        var maskedEx = await Should.ThrowAsync<WebSqlPolicyException>(() => harness.ExecuteAsync(RevenueSql));
        maskedEx.Code.ShouldBe(MaskedAggregationException.ErrorCodeConst);
        harness.Backend.CallCount.ShouldBe(2);

        // Restore Clear and verify table-level masking rule change on metadata also invalidates cached entry.
        harness.Pdp.ColumnAccess["amount"] = ColumnAccessLevel.Clear;
        var clean = await harness.ExecuteAsync(RevenueSql);
        clean.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);

        await harness.UpdateOrdersMaskRuleAsync("region", new MaskingRule { RuleType = "REDACT", Replacement = "***" });
        var afterRuleChange = await harness.ExecuteAsync(RevenueSql);
        afterRuleChange.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernanceTableAndCatalogChanges_InvalidateCachedEntries()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);

        await harness.ExecuteAsync(RevenueSql);
        harness.Backend.CallCount.ShouldBe(1);

        // 1. Governance epoch bump invalidates cached entry.
        harness.BumpGovernanceEpoch();
        var afterGov = await harness.ExecuteAsync(RevenueSql);
        afterGov.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(2);

        // 2. Table epoch bump invalidates cached entry.
        harness.TableEpochs.Epochs![OrdersTable] = 2;
        var afterTable = await harness.ExecuteAsync(RevenueSql);
        afterTable.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(3);

        // 3. Semantic catalog manifest update invalidates cached entry.
        await harness.RegisterManifestVersionAsync("2.0");
        var afterCatalog = await harness.ExecuteAsync(RevenueSql);
        afterCatalog.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        harness.Backend.CallCount.ShouldBe(4);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CacheHit_WritesRequiredAuditEntryWithCacheStatus_AndFailsClosedOnAuditFailure()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);

        await harness.ExecuteAsync(RevenueSql);
        harness.AuditEntries.Clear();
        harness.Time.Advance(TimeSpan.FromSeconds(7));

        var hit = await harness.ExecuteAsync(RevenueSql);
        hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        hit.Outcomes[0].AgeSeconds.ShouldBe(7);
        harness.Backend.CallCount.ShouldBe(1);

        var auditEntry = harness.AuditEntries.Single(e => e.EventType == AuditEventTypes.MetricQuery);
        auditEntry.Decision.ShouldBe("ALLOW");
        auditEntry.DetailsJson.ShouldContain("\"resultCache\":\"hit\"");
        auditEntry.DetailsJson.ShouldContain("\"resultCacheAgeSeconds\":7");
        auditEntry.DetailsJson.ShouldContain("\"resultCacheStoredTraceId\"");

        // Fail-closed: if audit writer is unavailable on a hit, no rows are served.
        harness.FailAudit = true;
        await Should.ThrowAsync<AuditUnavailableException>(() => harness.ExecuteAsync(RevenueSql));
        harness.Backend.CallCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CacheHit_WritesTheTableEntryAndTheUsageFactOfEachSourceTable()
    {
        using var harness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60);

        await harness.ExecuteAsync(RevenueSql);
        harness.AuditEntries.Clear();
        harness.Usage.Clear();

        var hit = await harness.ExecuteAsync(RevenueSql);

        hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
        var tableEntry = harness.AuditEntries.Where(e => e.EventType == AuditEventTypes.TableQuery).ShouldHaveSingleItem();
        tableEntry.TargetTable.ShouldBe(OrdersTable.ToString());
        tableEntry.DetailsJson.ShouldContain("\"statementEvent\":\"METRIC_QUERY\"");
        var fact = harness.Usage.Facts.ShouldHaveSingleItem();
        fact.Table.ShouldBe(OrdersTable);
        fact.Rows.ShouldBe(2);
        fact.RowsMeasured.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PerSourceTtlSeconds_HonouredWithFakeTimeProvider_ShorterAndLongerThanLegacy60s()
    {
        // 1. Short per-source TTL (15s): hits at 14s, expires at 16s.
        using (var shortHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 15))
        {
            await shortHarness.ExecuteAsync(RevenueSql);
            shortHarness.Backend.CallCount.ShouldBe(1);

            shortHarness.Time.Advance(TimeSpan.FromSeconds(14));
            var hit = await shortHarness.ExecuteAsync(RevenueSql);
            hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
            hit.Outcomes[0].AgeSeconds.ShouldBe(14);
            shortHarness.Backend.CallCount.ShouldBe(1);

            shortHarness.Time.Advance(TimeSpan.FromSeconds(2));
            var expired = await shortHarness.ExecuteAsync(RevenueSql);
            expired.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
            shortHarness.Backend.CallCount.ShouldBe(2);
        }

        // 2. Long per-source TTL (120s): still hits at 90s (proves hardcoded 60s TTL is gone).
        using (var longHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 120))
        {
            await longHarness.ExecuteAsync(RevenueSql);
            longHarness.Backend.CallCount.ShouldBe(1);

            longHarness.Time.Advance(TimeSpan.FromSeconds(90));
            var hit = await longHarness.ExecuteAsync(RevenueSql);
            hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
            hit.Outcomes[0].AgeSeconds.ShouldBe(90);
            longHarness.Backend.CallCount.ShouldBe(1);
        }

        // 3. Per-source TTL = 0 disables caching completely.
        using (var disabledHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 0))
        {
            var r1 = await disabledHarness.ExecuteAsync(RevenueSql);
            var r2 = await disabledHarness.ExecuteAsync(RevenueSql);
            r1.Outcomes.ShouldBeEmpty();
            r2.Outcomes.ShouldBeEmpty();
            disabledHarness.Backend.CallCount.ShouldBe(2);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MultiSourceQuery_UsesMinimumTtl_AndRefusesWhenAnySourceDisabledOrDelegated()
    {
        const string crossModelSql = "SELECT customer_tier, total_revenue FROM semantic.metrics GROUP BY customer_tier";

        // 1. Source A = 30s, Source B = 10s -> effective TTL is 10s.
        using (var multiHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 30, crmTtlSeconds: 10))
        {
            await multiHarness.ExecuteAsync(crossModelSql);
            multiHarness.Backend.CallCount.ShouldBe(1);

            multiHarness.Time.Advance(TimeSpan.FromSeconds(9));
            var hit = await multiHarness.ExecuteAsync(crossModelSql);
            hit.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);
            multiHarness.Backend.CallCount.ShouldBe(1);

            multiHarness.Time.Advance(TimeSpan.FromSeconds(2));
            var miss = await multiHarness.ExecuteAsync(crossModelSql);
            miss.Outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
            multiHarness.Backend.CallCount.ShouldBe(2);
        }

        // 2. Source B has TTL = 0 -> query is not cached even though Source A has TTL = 30.
        using (var disabledJoinHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 30, crmTtlSeconds: 0))
        {
            var r1 = await disabledJoinHarness.ExecuteAsync(crossModelSql);
            var r2 = await disabledJoinHarness.ExecuteAsync(crossModelSql);
            r1.Outcomes.ShouldBeEmpty();
            r2.Outcomes.ShouldBeEmpty();
            disabledJoinHarness.Backend.CallCount.ShouldBe(2);
        }

        // 3. Source B is Delegated -> query is marked Ineligible (delegated_source) and never cached.
        using (var delegatedHarness = await SemanticCacheTestHarness.CreateAsync(
            salesTtlSeconds: 30,
            crmTtlSeconds: 30,
            crmEnforcementMode: EnforcementMode.Delegated))
        {
            var r1 = await delegatedHarness.ExecuteAsync(crossModelSql);
            var r2 = await delegatedHarness.ExecuteAsync(crossModelSql);
            r1.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
            r1.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.DelegatedSource);
            r2.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
            delegatedHarness.Backend.CallCount.ShouldBe(2);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task EligibilityAndIsolation_GlobalGate_TableAllowlist_CallerIsolation_AndMidFlightGovernanceChange()
    {
        // 1. Global ResultCacheMaxMegabytes = 0 disables caching and clears existing entries.
        using (var gateHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60))
        {
            await gateHarness.ExecuteAsync(RevenueSql);
            gateHarness.Cache.EntryCount.ShouldBe(1);

            gateHarness.Monitor.SetCurrent(new GatewayOptions
            {
                WebSql = new WebSqlOptions { ResultCacheMaxMegabytes = 0 },
                DataSources = gateHarness.Monitor.CurrentValue.DataSources
            });

            gateHarness.Cache.EntryCount.ShouldBe(0);
            var afterOff = await gateHarness.ExecuteAsync(RevenueSql);
            afterOff.Outcomes.ShouldBeEmpty();
            gateHarness.Backend.CallCount.ShouldBe(2);
        }

        // 2. ResultCacheTables allowlist rejects unlisted tables as Ineligible(table_not_listed).
        using (var allowlistHarness = await SemanticCacheTestHarness.CreateAsync(
            salesTtlSeconds: 60,
            salesAllowedTables: ["dbo.other_table"]))
        {
            var r1 = await allowlistHarness.ExecuteAsync(RevenueSql);
            r1.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
            r1.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.TableNotListed);
            allowlistHarness.Backend.CallCount.ShouldBe(1);
        }

        // 3. Different caller SID or roles never hit another caller's entry.
        using (var callerHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60))
        {
            await callerHarness.ExecuteAsync(RevenueSql, userSid: "user-1", role: "analyst");
            var otherUser = await callerHarness.ExecuteAsync(RevenueSql, userSid: "user-2", role: "analyst");
            var otherRole = await callerHarness.ExecuteAsync(RevenueSql, userSid: "user-1", role: "manager");

            otherUser.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
            otherRole.Outcomes[0].Status.ShouldBe(WebSqlResultCacheStatus.Miss);
            callerHarness.Backend.CallCount.ShouldBe(3);
        }

        // 4. Mid-flight governance epoch change prevents committing stale result.
        using (var midFlightHarness = await SemanticCacheTestHarness.CreateAsync(salesTtlSeconds: 60))
        {
            midFlightHarness.Backend.OnBeforeReturn = () => midFlightHarness.BumpGovernanceEpoch();

            var run = await midFlightHarness.ExecuteAsync(RevenueSql);
            run.Outcomes.Last().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
            run.Outcomes.Last().Reason.ShouldBe(WebSqlResultCacheReasons.GovernanceChanged);
            midFlightHarness.Cache.EntryCount.ShouldBe(0);
        }

        // 5. Databricks OAuthObo source is marked Ineligible(per_user_credentials).
        using (var oboHarness = await SemanticCacheTestHarness.CreateAsync(
            salesTtlSeconds: 60,
            salesUseObo: true))
        {
            var run = await oboHarness.ExecuteAsync(RevenueSql);
            run.Outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Ineligible);
            run.Outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.PerUserCredentials);
            oboHarness.Cache.EntryCount.ShouldBe(0);
        }
    }

    private sealed class SemanticCacheTestHarness : IDisposable
    {
        public FakeTimeProvider Time { get; }
        public StaticOptionsMonitor<GatewayOptions> Monitor { get; }
        public MutableEpochStore EpochStore { get; } = new();
        public GovernanceEpochProvider Governance { get; }
        public FakeEpochService TableEpochs { get; } = new();
        public WebSqlResultCache Cache { get; }
        public InMemorySemanticCatalog Catalog { get; }
        public InMemoryTableMetadataRepository MetadataRepo { get; } = new();
        public SwitchablePdp Pdp { get; }
        public RowFilterAwareSemanticBackend Backend { get; }
        public List<AuditLogEntry> AuditEntries { get; } = [];
        public bool FailAudit { get; set; }
        public RecordingUsageRecorder Usage { get; } = new();

        private readonly SemanticWebSqlExecutionService _webSql;
        private readonly TableMetadata _ordersMetadata;

        private SemanticCacheTestHarness(
            GatewayOptions initialOptions,
            InMemorySemanticCatalog catalog,
            TableMetadata ordersMetadata,
            SwitchablePdp pdp,
            RowFilterAwareSemanticBackend backend)
        {
            Time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
            Monitor = new StaticOptionsMonitor<GatewayOptions>(initialOptions);
            Governance = new GovernanceEpochProvider(EpochStore, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
            Cache = new WebSqlResultCache(Monitor, Governance, TableEpochs, Time);
            Catalog = catalog;
            _ordersMetadata = ordersMetadata;
            Pdp = pdp;
            Backend = backend;

            var auditWriter = new SwitchableAuditWriter(AuditEntries, () => FailAudit);
            var metricService = new SemanticMetricQueryService(
                catalog,
                new UnusedAggregationService(),
                MetadataRepo,
                pdp,
                auditWriter: auditWriter,
                gatewayOptions: Options.Create(initialOptions),
                backends: [backend],
                resultCache: Cache,
                gatewayOptionsMonitor: Monitor,
                usageRecorder: Usage);

            _webSql = new SemanticWebSqlExecutionService(catalog, metricService, Options.Create(initialOptions));
        }

        public static async Task<SemanticCacheTestHarness> CreateAsync(
            int salesTtlSeconds,
            int crmTtlSeconds = 60,
            EnforcementMode crmEnforcementMode = EnforcementMode.AutherisEnforced,
            IReadOnlyList<string>? salesAllowedTables = null,
            bool salesUseObo = false)
        {
            var salesConnection = new DataSourceConnectionOptions
            {
                Provider = salesUseObo ? "Databricks" : "SqlServer",
                ConnectionString = salesUseObo ? string.Empty : "Server=sales;Database=orders;",
                ResultCacheTtlSeconds = salesTtlSeconds,
                ResultCacheTables = salesAllowedTables ?? [],
                EnforcementMode = EnforcementMode.AutherisEnforced,
                Databricks = salesUseObo
                    ? new DatabricksDataSourceOptions
                    {
                        Host = "adb.example.com",
                        WarehouseId = "wh-1",
                        Auth = new DatabricksAuthOptions { Mode = DatabricksAuthMode.OAuthObo }
                    }
                    : null
            };

            var crmConnection = new DataSourceConnectionOptions
            {
                Provider = "PostgreSql",
                ConnectionString = "Host=crm;Database=customers;",
                ResultCacheTtlSeconds = crmTtlSeconds,
                EnforcementMode = crmEnforcementMode
            };

            var options = new GatewayOptions
            {
                WebSql = new WebSqlOptions { ResultCacheMaxMegabytes = 16 },
                DataSources = new SqlDataSourceOptions
                {
                    Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["sales_db"] = salesConnection,
                        ["crm_db"] = crmConnection
                    }
                }
            };

            var catalog = new InMemorySemanticCatalog(Options.Create(options));
            await catalog.RegisterManifestAsync(BuildManifest("1.0"));

            var ordersMeta = new TableMetadata
            {
                Identifier = OrdersTable,
                Table = new Table { SchemaName = "dbo", TableName = "orders", SourceName = "sales_db", IsActive = true },
                Columns =
                [
                    new TableColumn { ColumnName = "order_id", DataType = "int" },
                    new TableColumn { ColumnName = "customer_id", DataType = "int" },
                    new TableColumn { ColumnName = "region", DataType = "nvarchar" },
                    new TableColumn { ColumnName = "amount", DataType = "decimal" }
                ]
            };

            var customersMeta = new TableMetadata
            {
                Identifier = CustomersTable,
                Table = new Table { SchemaName = "dbo", TableName = "customers", SourceName = "crm_db", IsActive = true },
                Columns =
                [
                    new TableColumn { ColumnName = "customer_id", DataType = "int" },
                    new TableColumn { ColumnName = "customer_tier", DataType = "nvarchar" }
                ]
            };

            var pdp = new SwitchablePdp();
            var backend = new RowFilterAwareSemanticBackend();
            var harness = new SemanticCacheTestHarness(options, catalog, ordersMeta, pdp, backend);
            await harness.MetadataRepo.UpsertTableMetadataAsync(ordersMeta);
            await harness.MetadataRepo.UpsertTableMetadataAsync(customersMeta);
            return harness;
        }

        public async Task<(GovernedSqlResult Result, List<WebSqlResultCacheOutcome> Outcomes)> ExecuteAsync(
            string sql,
            string userSid = "user-1",
            string role = "analyst",
            WebSqlResultCacheMode mode = WebSqlResultCacheMode.Default)
        {
            var outcomes = new List<WebSqlResultCacheOutcome>();
            var request = new GovernedSqlQueryRequest(sql)
            {
                ResultCache = new WebSqlResultCacheRequest(mode, "json", outcomes.Add)
            };

            var user = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("sub", userSid),
                new Claim(ClaimTypes.Role, role)
            ], "TestAuth"));

            var result = await _webSql.ExecuteQueryBufferedAsync(request, user);
            return (result, outcomes);
        }

        public void BumpGovernanceEpoch()
        {
            EpochStore.Epoch++;
            Governance.InvalidateAll();
        }

        public Task RegisterManifestVersionAsync(string version) =>
            Catalog.RegisterManifestAsync(BuildManifest(version));

        public Task UpdateOrdersMaskRuleAsync(string columnName, MaskingRule rule)
        {
            var updated = _ordersMetadata with
            {
                ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
                {
                    [columnName] = rule
                }
            };
            return MetadataRepo.UpsertTableMetadataAsync(updated);
        }

        private static DbtSemanticManifest BuildManifest(string version) =>
            new(
                SemanticModels:
                [
                    new DbtSemanticModel(
                        Name: "orders",
                        Description: "Orders fact model",
                        NodeRelation: "sales_db.dbo.orders",
                        Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
                        Measures: [new DbtMeasure("revenue", "sum", "amount", "Revenue", "EUR")],
                        Dimensions: [new DbtDimension("region", "categorical", "Sales region")]),
                    new DbtSemanticModel(
                        Name: "customers",
                        Description: "Customer dimension model",
                        NodeRelation: "crm_db.dbo.customers",
                        Entities: [new DbtEntity("customer_id", "primary")],
                        Measures: [],
                        Dimensions: [new DbtDimension("customer_tier", "categorical", "Customer tier")])
                ],
                Metrics:
                [
                    new DbtMetric(
                        "total_revenue",
                        "simple",
                        "Total revenue",
                        "Total Revenue",
                        null,
                        null,
                        ["region", "customer_tier"],
                        ["revenue"],
                        new Dictionary<string, string> { ["model"] = "orders" },
                        Unit: "EUR",
                        Version: version)
                ],
                Version: version);

        public void Dispose()
        {
            Cache.Dispose();
            Governance.Dispose();
        }
    }

    private sealed class SwitchablePdp : IAccessDecisionPoint
    {
        public bool DenyAll { get; set; }
        public string? RowFilterSql { get; set; }
        public string? MandatoryPredicateSql { get; set; }
        public Dictionary<string, ColumnAccessLevel> ColumnAccess { get; } = new(StringComparer.OrdinalIgnoreCase)
        {
            ["order_id"] = ColumnAccessLevel.Clear,
            ["customer_id"] = ColumnAccessLevel.Clear,
            ["region"] = ColumnAccessLevel.Clear,
            ["amount"] = ColumnAccessLevel.Clear,
            ["customer_tier"] = ColumnAccessLevel.Clear
        };

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            if (DenyAll)
            {
                return ValueTask.FromResult(TableAccessDecision.Denied(request.Object.Identifier, "Grant revoked.") with
                {
                    DenialKind = TableAccessDenialKind.ConsentMissing,
                    EvaluatedByPdp = true
                });
            }

            var decision = TableAccessDecision.Allowed(
                request.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(ColumnAccess, StringComparer.OrdinalIgnoreCase),
                rowFilterSql: RowFilterSql) with
            {
                EvaluatedByPdp = true
            };

            if (!string.IsNullOrWhiteSpace(MandatoryPredicateSql))
            {
                decision = decision.WithMandatoryPredicate(MandatoryPredicateSql, ["vf-scope"]);
            }

            return ValueTask.FromResult(decision);
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class RowFilterAwareSemanticBackend : ISemanticQueryBackend
    {
        public int CallCount { get; private set; }
        public Action? OnBeforeReturn { get; set; }
        public string BackendName => SemanticBackendKind.SqlEngine;
        public string EnforcementMode => SemanticEnforcementMode.AutherisGateway;
        public int Priority => 100;
        public bool CanHandle(SemanticQueryPlan plan) => true;

        public Task<SemanticBackendResult> ExecuteAsync(
            ClaimsPrincipal principal,
            SemanticQueryPlan plan,
            CancellationToken ct = default)
        {
            CallCount++;
            var anchorTable = plan.ResolvedTables[plan.AnchorModel.Name];
            var decision = plan.TableDecisions[plan.AnchorModel.Name];

            // Mirror GovernedAggregationService masked-column rejection on measure column.
            if (decision.GetEffectiveColumnAccess("amount", anchorTable) == ColumnAccessLevel.Mask)
            {
                throw new MaskedAggregationException("amount");
            }

            List<AggregationGroupRow> groups;
            if (plan.GroupByDimensions.Contains("customer_tier", StringComparer.OrdinalIgnoreCase))
            {
                groups =
                [
                    new AggregationGroupRow(
                        new Dictionary<string, object?> { ["customer_tier"] = "Enterprise" },
                        Count: 10,
                        new Dictionary<string, object?> { ["revenue"] = 800m, ["total_revenue"] = 800m })
                ];
            }
            else
            {
                groups =
                [
                    new AggregationGroupRow(
                        new Dictionary<string, object?> { ["region"] = "EU" },
                        Count: 6,
                        new Dictionary<string, object?> { ["revenue"] = 300m, ["total_revenue"] = 300m }),
                    new AggregationGroupRow(
                        new Dictionary<string, object?> { ["region"] = "US" },
                        Count: 5,
                        new Dictionary<string, object?> { ["revenue"] = 200m, ["total_revenue"] = 200m })
                ];

                if (decision.CombinedRowFilterSql is { } rf)
                {
                    if (rf.Contains("'EU'", StringComparison.OrdinalIgnoreCase))
                    {
                        groups = groups.Where(g => Equals(g.GroupKey["region"], "EU")).ToList();
                    }
                    else if (rf.Contains("'US'", StringComparison.OrdinalIgnoreCase))
                    {
                        groups = groups.Where(g => Equals(g.GroupKey["region"], "US")).ToList();
                    }
                }
            }

            OnBeforeReturn?.Invoke();
            var metadata = new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false, MinGroupSizeSource.Default);
            return Task.FromResult(new SemanticBackendResult(groups, null, metadata, BackendName, EnforcementMode));
        }
    }

    private sealed class SwitchableAuditWriter(List<AuditLogEntry> entries, Func<bool> shouldFail) : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (shouldFail())
            {
                throw new AuditUnavailableException("Audit store unavailable.", new InvalidOperationException("offline"));
            }

            entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (!shouldFail())
            {
                entries.Add(entry);
            }

            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            RecordRequiredAsync(entry, ct);
    }

    private sealed class UnusedAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new NotSupportedException("Backend stub handles execution.");
    }
}
