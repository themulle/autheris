namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.View;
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
using TrinoSqlEngine.Ast.Emit;
using Xunit;

public sealed class SemanticWebSqlExecutionTests
{

    private static ClaimsPrincipal MakeUser(string sid = "user-1", string? role = null)
    {
        var claims = new List<Claim>
        {
            new("sub", sid),
            new("tenant_id", "default")
        };
        if (role is not null)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static async Task<(InMemorySemanticCatalog Catalog, FakeMetricQueryService MetricService, SemanticWebSqlExecutionService WebSql)> CreateHarnessAsync()
    {
        var opts = Options.Create(new GatewayOptions());
        var catalog = new InMemorySemanticCatalog(opts);
        var manifest = new DbtSemanticManifest(
            SemanticModels:
            [
                new DbtSemanticModel(
                    Name: "orders",
                    Description: "Order facts",
                    NodeRelation: "sqlsrv.dbo.orders",
                    Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
                    Measures:
                    [
                        new DbtMeasure("revenue", "sum", "amount", "Total revenue", "EUR"),
                        new DbtMeasure("order_cnt", "count", "1", "Order count", "count")
                    ],
                    Dimensions:
                    [
                        new DbtDimension("region", "categorical", "Sales region"),
                        new DbtDimension("order_date", "time", "Order date", TimeGranularity: "day", AllowedTimeGranularities: ["day", "week", "month"])
                    ])
            ],
            Metrics:
            [
                new DbtMetric("total_revenue", "simple", "Gross revenue in EUR", "Total Revenue", null, null, ["region", "order_date"], ["revenue"], new Dictionary<string, string>(), Unit: "EUR", AllowedTimeGranularities: ["day", "month"]),
                new DbtMetric("order_count", "simple", "Total order count", "Order Count", null, null, ["region"], ["order_cnt"], new Dictionary<string, string>(), Unit: "count"),
                new DbtMetric("avg_order_value", "ratio", "Average order value", "AOV", null, null, ["region"], ["revenue", "order_cnt"], new Dictionary<string, string>(), Unit: "EUR")
            ],
            Version: "1.12");

        await catalog.RegisterManifestAsync(manifest);

        var metricService = new FakeMetricQueryService(
        [
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "EU" },
                Count: 6,
                new Dictionary<string, object?> { ["total_revenue"] = 300m, ["order_count"] = 6L, ["avg_order_value"] = 50m }),
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "US" },
                Count: 5,
                new Dictionary<string, object?> { ["total_revenue"] = 200m, ["order_count"] = 5L, ["avg_order_value"] = 40m }),
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "APAC" },
                Count: 10,
                new Dictionary<string, object?> { ["total_revenue"] = 500m, ["order_count"] = 10L, ["avg_order_value"] = 50m })
        ]);

        var webSql = new SemanticWebSqlExecutionService(catalog, metricService, opts);
        return (catalog, metricService, webSql);
    }

    /// <summary>A name without a value in the result, for example a measure behind a metric, is refused instead of evaluating to NULL.</summary>
    [Theory]
    [InlineData("SELECT region, total_revenue, revenue * 2 AS x FROM semantic.metrics GROUP BY region", true)]
    [InlineData("SELECT region, total_revenue, coalesce(revenue, 0) AS x FROM semantic.metrics GROUP BY region", true)]
    [InlineData("SELECT region, total_revenue, RANK() OVER (ORDER BY revenue DESC) AS x FROM semantic.metrics GROUP BY region", true)]
    [InlineData("SELECT region, order_date, total_revenue FROM semantic.metrics GROUP BY region", true)]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY revenue", true)]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY order_count", true)]
    [InlineData("SELECT * FROM (SELECT region, total_revenue FROM semantic.metrics GROUP BY region) v WHERE revenue > 1", true)]
    [InlineData("SELECT * FROM (SELECT region, total_revenue FROM semantic.metrics GROUP BY region) v ORDER BY revenue", true)]
    [InlineData("SELECT region, total_revenue * 2 AS x, CASE WHEN region = 'EU' THEN 1 ELSE 0 END AS y FROM semantic.metrics GROUP BY region ORDER BY x DESC", false)]
    [InlineData("SELECT total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY region", false)]
    [InlineData("SELECT * FROM (SELECT region, total_revenue AS rev FROM semantic.metrics GROUP BY region) v WHERE rev > @min ORDER BY rev", false)]
    public async Task ANameWithoutAValueInTheResult_IsRefused(string sql, bool refused)
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        var request = new GovernedSqlQueryRequest(sql, Parameters: sql.Contains('@') ? new Dictionary<string, object?> { ["min"] = 1 } : null);

        if (refused)
        {
            (await Should.ThrowAsync<WebSqlPolicyException>(() => webSql.ExecuteQueryBufferedAsync(request, MakeUser()))).Code.ShouldBe("SEMANTIC_EXPRESSION_NOT_SUPPORTED");
        }
        else
        {
            (await webSql.ExecuteQueryBufferedAsync(request, MakeUser())).RowCount.ShouldBe(3);
        }
    }

    /// <summary>The metric query returns EU 300, US 200, APAC 500 in this order, so a sort by a value that is not there shows at once.</summary>
    [Theory]
    [InlineData("SELECT region, MEASURE(total_revenue) AS rev FROM semantic.metrics GROUP BY region ORDER BY MEASURE(total_revenue) DESC", "total_revenue", "APAC,EU,US")]
    [InlineData("SELECT region, total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY total_revenue DESC", "total_revenue", "APAC,EU,US")]
    [InlineData("SELECT region, total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY total_revenue * -1", null, "APAC,EU,US")]
    [InlineData("SELECT region, total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY MEASURE(total_revenue) + rev", null, "US,EU,APAC")]
    [InlineData("SELECT region AS r, total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY region DESC", "region", "US,EU,APAC")]
    // an output with the name of a metric: the plain name is the output, MEASURE is the metric
    [InlineData("SELECT region, total_revenue * -1 AS order_count, order_count AS n FROM semantic.metrics GROUP BY region ORDER BY order_count", null, "APAC,EU,US")]
    [InlineData("SELECT region, total_revenue * -1 AS order_count, order_count AS n FROM semantic.metrics GROUP BY region ORDER BY MEASURE(order_count) DESC", "order_count", "APAC,EU,US")]
    // NULLS FIRST and NULLS LAST place a NULL whatever the direction is; the order and the limit then stay out of the metric query
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY nullif(region, 'EU') NULLS LAST", null, "APAC,US,EU")]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY nullif(region, 'EU') DESC NULLS FIRST", null, "EU,US,APAC")]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY total_revenue DESC NULLS LAST", null, "APAC,EU,US")]
    // the entity prefix of a grouped dimension names the dimension
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY customer__region DESC", null, "US,EU,APAC")]
    [InlineData("SELECT region AS r, total_revenue FROM semantic.metrics GROUP BY region ORDER BY customer__region DESC", null, "US,EU,APAC")]
    public async Task OrderBy_SortsByTheValueOfTheMetric_WhateverItIsCalledInTheResult(string sql, string? pushed, string expected)
    {
        var (_, metrics, webSql) = await CreateHarnessAsync();

        var result = await webSql.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql), MakeUser());
        var first = await webSql.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql + " LIMIT 1"), MakeUser());

        string.Join(',', result.Rows.Select(r => r.GetValueOrDefault("region") ?? r["r"])).ShouldBe(expected);
        metrics.LastRequest!.OrderBy?.Select(o => o.Column).ShouldBe(pushed is null ? null : [pushed]);
        metrics.LastRequest.Limit.ShouldBe(pushed is null ? null : 1);
        first.Rows.ShouldHaveSingleItem().Values.First().ShouldBe(expected.Split(',')[0]);
    }

    /// <summary>A key that is not selected is sorted by the metric query; the rows keep that order. Around an expression it has no value anywhere.</summary>
    [Theory]
    [InlineData("SELECT region FROM semantic.metrics GROUP BY region ORDER BY MEASURE(total_revenue)", true)]
    [InlineData("SELECT total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY region, rev", false)]
    [InlineData("SELECT total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY coalesce(region, 'x')", true)]
    [InlineData("SELECT total_revenue AS rev FROM semantic.metrics GROUP BY region ORDER BY region NULLS LAST", true)]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY customer__country", true)]
    [InlineData("SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY RANK() OVER (ORDER BY total_revenue)", true)]
    [InlineData("SELECT * FROM (SELECT region, total_revenue FROM semantic.metrics GROUP BY region) v ORDER BY 1", true)]
    public async Task OrderBy_OfAKeyThatIsNotSelected_IsPushedOrRefused(string sql, bool refused)
    {
        var (_, metrics, webSql) = await CreateHarnessAsync();
        var run = () => webSql.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql), MakeUser());

        if (refused)
        {
            await Should.ThrowAsync<Exception>(run);
            metrics.CallCount.ShouldBe(0);
            return;
        }

        var result = await run();
        metrics.LastRequest!.OrderBy!.Select(o => o.Column).ShouldBe(["region", "total_revenue"]);
        result.Rows.Select(r => r["rev"]).ShouldBe([300m, 200m, 500m], "the order of the metric query stays");
    }

    [Fact]
    public async Task WindowOrder_PlacesNullAsStated()
    {
        var (_, _, webSql) = await CreateHarnessAsync();

        var result = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT region, total_revenue, ROW_NUMBER() OVER (ORDER BY nullif(region, 'EU') NULLS LAST) AS n FROM semantic.metrics GROUP BY region ORDER BY n"), MakeUser());

        result.Rows.Select(r => r["region"]).ShouldBe(["APAC", "US", "EU"]);
    }

    [Fact]
    public async Task CertifiedSemanticQuery_ReturnsExactMetricsAndCertifiedTrue()
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        SemanticExecutionMetadata? meta = null;

        var request = new GovernedSqlQueryRequest(
            "SELECT region, MEASURE(total_revenue) AS rev, avg_order_value FROM semantic.metrics GROUP BY region ORDER BY rev DESC")
        {
            OnSemanticMetadata = m => meta = m
        };

        var result = await webSql.ExecuteQueryBufferedAsync(request, MakeUser());

        result.RowCount.ShouldBe(3);
        result.Rows[0]["region"].ShouldBe("APAC");
        result.Rows[0]["rev"].ShouldBe(500m);
        result.Rows[0]["avg_order_value"].ShouldBe(50m);
        result.Rows[1]["region"].ShouldBe("EU");
        result.Rows[2]["region"].ShouldBe("US");

        meta.ShouldNotBeNull();
        meta!.Certified.ShouldBeTrue();
        meta.UncertifiedColumns.ShouldBeEmpty();
        meta.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        meta.Enforcement.ShouldBe(SemanticEnforcementMode.AutherisGateway);
        meta.ManifestVersion.ShouldBe("1.12");
    }

    [Fact]
    public async Task AdHocCalculationAndPostProcessing_RankAndShareOfTotal_MarkedUncertified()
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        SemanticExecutionMetadata? meta = null;

        var sql =
            "SELECT region, total_revenue, " +
            "total_revenue / order_count AS adhoc_aov, " +
            "RANK() OVER (ORDER BY total_revenue DESC) AS rev_rank, " +
            "total_revenue / SUM(total_revenue) OVER () AS rev_share " +
            "FROM semantic.metrics GROUP BY region ORDER BY rev_rank ASC";

        var request = new GovernedSqlQueryRequest(sql)
        {
            OnSemanticMetadata = m => meta = m
        };

        var result = await webSql.ExecuteQueryBufferedAsync(request, MakeUser());

        result.RowCount.ShouldBe(3);
        result.Rows[0]["region"].ShouldBe("APAC");
        result.Rows[0]["adhoc_aov"].ShouldBe(50m);
        result.Rows[0]["rev_rank"].ShouldBe(1L);
        result.Rows[0]["rev_share"].ShouldBe(0.5m);

        result.Rows[1]["region"].ShouldBe("EU");
        result.Rows[1]["rev_rank"].ShouldBe(2L);
        result.Rows[1]["rev_share"].ShouldBe(0.3m);

        result.Rows[2]["region"].ShouldBe("US");
        result.Rows[2]["adhoc_aov"].ShouldBe(40m);
        result.Rows[2]["rev_rank"].ShouldBe(3L);
        result.Rows[2]["rev_share"].ShouldBe(0.2m);

        meta.ShouldNotBeNull();
        meta!.Certified.ShouldBeFalse();
        meta.UncertifiedColumns.ShouldBe(["adhoc_aov", "rev_rank", "rev_share"]);
    }

    [Fact]
    public async Task OptionalFilter_NullDropsCondition_NonNullBinds_MissingParameterRejected()
    {
        var (_, metricService, webSql) = await CreateHarnessAsync();
        const string sql = "SELECT region, total_revenue FROM semantic.metrics WHERE (@region IS NULL OR region = @region) GROUP BY region";

        // 1. Null parameter drops the optional filter.
        var nullResult = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql, new Dictionary<string, object?> { ["region"] = null }),
            MakeUser());
        nullResult.RowCount.ShouldBe(3);
        metricService.LastRequest!.Where.ShouldBeNull();

        // 2. Non-null parameter binds the predicate.
        var filteredResult = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql, new Dictionary<string, object?> { ["region"] = "EU" }),
            MakeUser());
        filteredResult.RowCount.ShouldBe(1);
        filteredResult.Rows[0]["region"].ShouldBe("EU");
        metricService.LastRequest!.Where.ShouldNotBeNull().SqlPredicate.ShouldNotContain("EU");

        // 3. Omitted parameter fails closed with SQL_PARAMETER_MISSING.
        var ex = await Should.ThrowAsync<GovernedSqlException>(() =>
            webSql.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql), MakeUser()));
        ex.Code.ShouldBe(GovernedSqlErrorCodes.ParameterMissing);
    }

    [Fact]
    public async Task StructuredView_FilterSortAndTotalCount_WorkIdenticallyToTables()
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        const string baseSql = "SELECT region, total_revenue FROM semantic.metrics GROUP BY region";
        using var viewDoc = JsonDocument.Parse("""
        {
            "filter": { "column": "total_revenue", "op": "gte", "value": 300 },
            "orderBy": [{ "column": "total_revenue", "direction": "desc" }],
            "totalCount": true
        }
        """);

        var plan = WebSqlViewComposer.Plan(baseSql, viewDoc.RootElement);
        var dataReq = plan.Apply(new GovernedSqlQueryRequest(plan.Sql));
        var countReq = plan.ApplyCount(new GovernedSqlQueryRequest(plan.Sql))!;

        var countResult = await webSql.ExecuteQueryBufferedAsync(countReq, MakeUser());
        countResult.RowCount.ShouldBe(1);
        countResult.Rows[0]["total_count"].ShouldBe(2L);

        var dataResult = await webSql.ExecuteQueryBufferedAsync(dataReq, MakeUser());
        dataResult.RowCount.ShouldBe(2);
        dataResult.Rows[0]["region"].ShouldBe("APAC");
        dataResult.Rows[1]["region"].ShouldBe("EU");
    }

    [Fact]
    public async Task ResultCache_StoresHitsAndBypasses_AsForTables()
    {
        var (catalog, _, _) = await CreateHarnessAsync();
        var ordersTable = new TableIdentifier("sqlsrv", "dbo", "orders");
        var metadataRepo = new InMemoryTableMetadataRepository();
        await metadataRepo.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = ordersTable,
            Table = new Table { SchemaName = "dbo", TableName = "orders", SourceName = "sqlsrv", IsActive = true },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "nvarchar" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" }
            ]
        });

        var gwOptions = new GatewayOptions
        {
            WebSql = new WebSqlOptions { ResultCacheMaxMegabytes = 16 },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["sqlsrv"] = new()
                    {
                        Provider = "SqlServer",
                        ConnectionString = "Server=test;Database=orders;",
                        ResultCacheTtlSeconds = 60,
                        EnforcementMode = EnforcementMode.AutherisEnforced
                    }
                }
            }
        };

        var monitor = new StaticOptionsMonitor<GatewayOptions>(gwOptions);
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var epochStore = new MutableEpochStore();
        using var governance = new GovernanceEpochProvider(epochStore, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        var tableEpochs = new FakeEpochService();
        using var resultCache = new WebSqlResultCache(monitor, governance, tableEpochs, time);

        var audit = new InMemoryAuditLogRepository();
        var pdp = new AllowOrdersPdp(ordersTable);
        var backend = new CountingSemanticBackend(
        [
            new AggregationGroupRow(
                new Dictionary<string, object?> { ["region"] = "EU" },
                Count: 6,
                new Dictionary<string, object?> { ["revenue"] = 300m, ["total_revenue"] = 300m })
        ]);
        var unusedAgg = new UnusedAggregationService();
        var metricService = new SemanticMetricQueryService(
            catalog,
            unusedAgg,
            metadataRepo,
            audit,
            pdp,
            gatewayOptions: Options.Create(gwOptions),
            backends: [backend],
            resultCache: resultCache,
            gatewayOptionsMonitor: monitor);
        var webSql = new SemanticWebSqlExecutionService(catalog, metricService, Options.Create(gwOptions));

        const string sql = "SELECT region, total_revenue FROM semantic.metrics GROUP BY region";
        var outcomes = new List<WebSqlResultCacheOutcome>();

        // 1. First call executes backend and stores in shared result cache.
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add) },
            MakeUser());
        backend.CallCount.ShouldBe(1);
        outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);

        // 2. Second call hits cache without re-executing backend, while still authorizing and auditing.
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add) },
            MakeUser());
        backend.CallCount.ShouldBe(1);
        pdp.CallCount.ShouldBe(2);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);

        // 3. Bypass re-executes backend and reports Bypass.
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Bypass, "json", outcomes.Add) },
            MakeUser());
        backend.CallCount.ShouldBe(2);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Bypass);

        // 4. maxAgeSeconds hits when young, misses with max_age when too old (and replaces), and clamps to source TTL.
        time.Advance(TimeSpan.FromSeconds(10));
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add, MaxAgeSeconds: 10) },
            MakeUser());
        backend.CallCount.ShouldBe(2);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);

        time.Advance(TimeSpan.FromSeconds(5)); // age = 15s > 10s
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add, MaxAgeSeconds: 10) },
            MakeUser());
        backend.CallCount.ShouldBe(3);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.MaxAge);

        var maxAgeAudit = audit.Entries[^1].DetailsJson!;
        maxAgeAudit.ShouldContain("\"resultCacheMaxAgeSeconds\":10");
        maxAgeAudit.ShouldContain("\"resultCacheStore\":true");

        // 5. store: false serves young entry, and { maxAgeSeconds: 0, store: false } misses with store_disabled without overwriting.
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add, Store: false) },
            MakeUser());
        backend.CallCount.ShouldBe(3);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Hit);

        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add, MaxAgeSeconds: 0, Store: false) },
            MakeUser());
        backend.CallCount.ShouldBe(4);
        outcomes.ShouldHaveSingleItem().Status.ShouldBe(WebSqlResultCacheStatus.Miss);
        outcomes[0].Reason.ShouldBe(WebSqlResultCacheReasons.StoreDisabled);

        var noStoreAudit = audit.Entries[^1].DetailsJson!;
        noStoreAudit.ShouldContain("\"resultCacheMaxAgeSeconds\":0");
        noStoreAudit.ShouldContain("\"resultCacheStore\":false");

        // 6. maxAgeSeconds above source TTL (60s) is clamped and never serves past TTL.
        time.Advance(TimeSpan.FromSeconds(61));
        outcomes.Clear();
        await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql) { ResultCache = new WebSqlResultCacheRequest(WebSqlResultCacheMode.Default, "json", outcomes.Add, MaxAgeSeconds: 3600) },
            MakeUser());
        backend.CallCount.ShouldBe(5);
        outcomes.Select(o => o.Status).ShouldBe([WebSqlResultCacheStatus.Miss, WebSqlResultCacheStatus.Store]);
        outcomes[0].Reason.ShouldBeNull();
    }

    [Fact]
    public async Task Paging_ReturnsBoundedPagesAndNextContinuationToken()
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        const string sql = "SELECT region, total_revenue FROM semantic.metrics GROUP BY region ORDER BY total_revenue DESC";

        var page1 = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql, Page: new SqlPageWindow(0, 2, 1)),
            MakeUser());
        page1.RowCount.ShouldBe(2);
        page1.Truncated.ShouldBeTrue();
        page1.Next.ShouldNotBeNullOrWhiteSpace();
        page1.Rows[0]["region"].ShouldBe("APAC");
        page1.Rows[1]["region"].ShouldBe("EU");

        var page2 = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql, NextToken: page1.Next),
            MakeUser());
        page2.RowCount.ShouldBe(1);
        page2.Truncated.ShouldBeFalse();
        page2.Next.ShouldBeNull();
        page2.Rows[0]["region"].ShouldBe("US");
    }

    [Fact]
    public async Task Governance_DeniedOrUnknownMetric_IndistinguishableAndRawRowReadRefused()
    {
        var (_, metricService, webSql) = await CreateHarnessAsync();

        // 1. Raw row read without metrics is refused (aggregate-only surface).
        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            webSql.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT region FROM semantic.orders"),
                MakeUser()));

        // 2. Unknown semantic model is refused with the exact same exception type and message.
        var unknownModelEx = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            webSql.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT region, total_revenue FROM semantic.nonexistent_model GROUP BY region"),
                MakeUser()));

        // 3. Denied caller gets the exact same exception type and message (no existence oracle).
        metricService.DenyAll = true;
        var deniedEx = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            webSql.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT region, total_revenue FROM semantic.metrics GROUP BY region"),
                MakeUser()));

        deniedEx.Message.ShouldBe(unknownModelEx.Message);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Issue1762_FullForm_DomainSchemaAccepted_LikeShortForm()
    {
        var (_, _, webSql) = await CreateHarnessAsync();
        var schema = SemanticVirtualTables.DomainSchema();

        var fullResult = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest($"SELECT region, MEASURE(total_revenue) AS rev FROM semantic.{schema}.orders GROUP BY region"),
            MakeUser());
        var shortResult = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT region, MEASURE(total_revenue) AS rev FROM semantic.orders GROUP BY region"),
            MakeUser());
        fullResult.RowCount.ShouldBe(shortResult.RowCount);

        await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            webSql.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT region, MEASURE(total_revenue) AS rev FROM semantic.nonexistent_model GROUP BY region"),
                MakeUser()));
    }

    [Fact]
    public async Task DiscoveryEnricherAndMetricSummary_ExposeBackendEnforcementUnitsAndAllowedTimeGrains()
    {
        var (catalog, _, _) = await CreateHarnessAsync();

        var metric = await catalog.GetMetricAsync("total_revenue");
        var summary = MetricDefinitionSummary.From(metric!);
        summary.Description.ShouldBe("Gross revenue in EUR");
        summary.Unit.ShouldBe("EUR");

        var virtualTable = new TableMetadata
        {
            Identifier = SemanticVirtualTables.IdentifierFor("orders"),
            Table = new Table
            {
                SchemaName = SemanticVirtualTables.SchemaFor(),
                TableName = "orders",
                DocumentationSource = SemanticVirtualTables.SourceMarker,
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.View
            },
            Columns = []
        };

        var info = await SemanticDiscoveryEnricher.BuildForTableAsync(virtualTable, catalog, metadataRepository: null);
        info.ShouldNotBeNull();
        info!.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        info.Enforcement.ShouldBe(SemanticEnforcementMode.AutherisGateway);
        info.Metrics!.ShouldContain(m => m.Name == "total_revenue" && m.Unit == "EUR");
        info.Dimensions!.ShouldContain(d => d.Name == "order_date" && d.TimeGranularity == "day");

        // Metric view physical table exposes Databricks backend + hybrid enforcement.
        var mvTable = new TableMetadata
        {
            Identifier = new TableIdentifier("dbx", "analytics", "sales_mv"),
            Table = new Table { SchemaName = "analytics", TableName = "sales_mv", IsActive = true, ObjectKind = DiscoveryObjectKind.MetricView },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Description = "Region", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "revenue", DataType = "decimal", Description = "Revenue", Role = MetricViewColumnRole.Measure }
            ]
        };

        var mvInfo = await SemanticDiscoveryEnricher.BuildForTableAsync(mvTable, catalog, metadataRepository: null);
        mvInfo.ShouldNotBeNull();
        mvInfo!.Backend.ShouldBe(SemanticBackendKind.DatabricksMetricView);
        mvInfo.Enforcement.ShouldBe(SemanticEnforcementMode.Hybrid);
        mvInfo.Metrics!.ShouldHaveSingleItem().Name.ShouldBe("revenue");
        mvInfo.Dimensions!.ShouldHaveSingleItem().Name.ShouldBe("region");
    }

    [Fact]
    public async Task TimeGrain_OrderByAndLimit_ForwardedToMetricQueryRequest()
    {
        var (_, metricService, webSql) = await CreateHarnessAsync();

        var result = await webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(
                "SELECT metric_time__month AS month, MEASURE(total_revenue) AS rev FROM semantic.metrics GROUP BY metric_time__month ORDER BY rev DESC LIMIT 2"),
            MakeUser());

        metricService.LastRequest.ShouldNotBeNull();
        metricService.LastRequest!.TimeGranularity.ShouldBe("month");
        metricService.LastRequest.GroupBy.ShouldBe(["metric_time__month"]);
        metricService.LastRequest.Limit.ShouldBe(2);
        metricService.LastRequest.OrderBy.ShouldNotBeNull();
        metricService.LastRequest.OrderBy!.ShouldHaveSingleItem();
        metricService.LastRequest.OrderBy![0].Column.ShouldBe("total_revenue");
        metricService.LastRequest.OrderBy![0].Descending.ShouldBeTrue();
        result.RowCount.ShouldBe(2);
    }

    private sealed class FakeMetricQueryService(IReadOnlyList<AggregationGroupRow> rows) : ISemanticMetricQueryService
    {
        public int CallCount { get; private set; }
        public MetricQueryRequest? LastRequest { get; private set; }
        public bool DenyAll { get; set; }

        public Task<MetricQueryResult> QueryMetricsAsync(ClaimsPrincipal principal, MetricQueryRequest request, CancellationToken ct = default)
        {
            CallCount++;
            LastRequest = request;
            if (DenyAll)
            {
                throw new GatewayForbiddenException("Access denied.");
            }

            IEnumerable<AggregationGroupRow> filtered = rows;
            // A literal stays in the predicate text; a bound parameter value travels in the clause parameters, never in the text.
            if (request.Where is not null &&
                (request.Where.SqlPredicate.Contains("'EU'", StringComparison.OrdinalIgnoreCase) ||
                 request.Where.Parameters.Values.Any(v => string.Equals(v as string, "EU", StringComparison.OrdinalIgnoreCase))))
            {
                filtered = rows.Where(r => string.Equals(r.GroupKey.GetValueOrDefault("region")?.ToString(), "EU", StringComparison.OrdinalIgnoreCase));
            }

            var metadata = new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false, MinGroupSizeSource.Default);
            return Task.FromResult(new MetricQueryResult(
                Metrics: request.Metrics,
                ManifestVersion: "1.12",
                Groups: filtered.ToList(),
                Totals: null,
                Metadata: metadata,
                MetricDefinitions: new Dictionary<string, MetricDefinitionSummary>())
            {
                Backend = SemanticBackendKind.SqlEngine,
                Enforcement = SemanticEnforcementMode.AutherisGateway
            });
        }
    }

    private sealed class AllowOrdersPdp(TableIdentifier table) : IAccessDecisionPoint
    {
        public int CallCount { get; private set; }

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            CallCount++;
            return ValueTask.FromResult(TableAccessDecision.Allowed(
                table,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                {
                    ["region"] = ColumnAccessLevel.Clear,
                    ["amount"] = ColumnAccessLevel.Clear
                }) with { EvaluatedByPdp = true });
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

    private sealed class CountingSemanticBackend(IReadOnlyList<AggregationGroupRow> groups) : ISemanticQueryBackend
    {
        public int CallCount { get; private set; }
        public string BackendName => SemanticBackendKind.SqlEngine;
        public string EnforcementMode => SemanticEnforcementMode.AutherisGateway;
        public int Priority => 100;
        public bool CanHandle(SemanticQueryPlan plan) => true;

        public Task<SemanticBackendResult> ExecuteAsync(ClaimsPrincipal principal, SemanticQueryPlan plan, CancellationToken ct = default)
        {
            CallCount++;
            var meta = new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false, MinGroupSizeSource.Default);
            return Task.FromResult(new SemanticBackendResult(groups, null, meta, BackendName, EnforcementMode));
        }
    }

    private sealed class UnusedAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new NotSupportedException("Backend stub handles execution.");
    }
}
