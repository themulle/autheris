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
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// WebSQL on the semantic surface: bound parameters in WHERE and in row-count positions (#1758) and the dry run (#1760). The harness runs
/// the real semantic pipeline (parser, metric query service, aggregation service, backends) against a SQL service that enforces the
/// parameter contract of the governed executor and compiles every planned read with the governed rewriter; no source is ever contacted.
/// </summary>
public sealed class SemanticWebSqlParameterAndDryRunTests
{
    private const string ReaderSid = "S-1-5-21-1758-READER";
    private const string MaskedSid = "S-1-5-21-1758-MASKED";
    private const string StrangerSid = "S-1-5-21-1758-STRANGER";
    private const string ProductSid = "S-1-5-21-1754-PRODUCT";
    private const string MetricSid = "S-1-5-21-1754-METRIC";

    private static readonly TableIdentifier OrdersId = new("pg", "public", "orders");
    private static readonly TableIdentifier CustomersId = new("pg", "public", "customers");

    private const string RegionSql = "SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis WHERE region = @r GROUP BY region";
    private const string RegionLiteralSql = "SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis WHERE region = 'North' GROUP BY region";
    private const string OptionalRegionSql = "SELECT region, MEASURE(revenue) AS u FROM semantic.metrics WHERE (@r IS NULL OR region = @r) GROUP BY region";

    private const string ManifestJson = """
    {
      "project_configuration": { "version": "1.12.6" },
      "semantic_models": [
        {
          "name": "orders_kpis",
          "node_relation": { "relation_name": "pg.public.orders" },
          "entities": [
            { "name": "order", "type": "primary", "expr": "order_id" },
            { "name": "customer", "type": "foreign", "expr": "customer_id" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "region", "type": "categorical" },
            { "name": "channel", "type": "categorical" },
            { "name": "order_date", "type": "time", "type_params": { "time_granularity": "day" } }
          ]
        },
        {
          "name": "customers",
          "node_relation": { "relation_name": "pg.public.customers" },
          "entities": [
            { "name": "customer", "type": "primary", "expr": "customer_id" }
          ],
          "measures": [],
          "dimensions": [
            { "name": "segment", "type": "categorical" }
          ]
        }
      ],
      "metrics": [
        {
          "name": "revenue",
          "type": "simple",
          "type_params": {
            "expr": "amount",
            "metric_aggregation_params": { "semantic_model": "orders_kpis", "agg": "sum", "agg_time_dimension": "order_date" }
          }
        },
        {
          "name": "largest_order",
          "type": "simple",
          "type_params": {
            "expr": "amount",
            "metric_aggregation_params": { "semantic_model": "orders_kpis", "agg": "max", "agg_time_dimension": "order_date" }
          }
        }
      ]
    }
    """;

    private static ClaimsPrincipal Caller(string sid = ReaderSid) =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst")        ], "TestAuth")));

    private static GovernedSqlQueryRequest Request(string sql, params (string Name, object? Value)[] parameters) =>
        new(sql, Parameters: parameters.Length == 0 ? null : parameters.ToDictionary(p => p.Name, p => p.Value), Transport: SqlTransports.WebSql);

    private static object? Json(string json) => JsonDocument.Parse(json).RootElement.Clone();

    // ---- #1758: bound parameters -------------------------------------------------------------------------------------------------------

    [Fact]
    public async Task BoundParameterInWhere_Executes_AndBindsTheValueAsAGatewayParameter()
    {
        var h = await Harness.CreateAsync();

        var result = await h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", Json("\"North\""))), Caller());

        result.Columns.ShouldBe(["region", "u"]);
        var read = h.Sql.Reads.ShouldHaveSingleItem();
        read.Request.PlannedTableRead.ShouldBeTrue();
        read.Request.Parameters.ShouldBeNull();
        read.Request.GatewayParameters.ShouldNotBeNull().Values.ShouldBe(["North"]);
        read.Request.Sql.ShouldNotContain("North");
        read.Compiled.Sql.ShouldNotContain("North");
    }

    [Fact]
    public async Task DocumentedOptionalFilter_OnSemanticMetrics_BindsWhenSet_AndDropsWhenNull()
    {
        var h = await Harness.CreateAsync();

        await h.WebSql.ExecuteQueryBufferedAsync(Request(OptionalRegionSql, ("r", Json("\"North\""))), Caller());
        h.Sql.Reads.ShouldHaveSingleItem().Request.GatewayParameters.ShouldNotBeNull().Values.ShouldBe(["North"]);

        await h.WebSql.ExecuteQueryBufferedAsync(Request(OptionalRegionSql, ("r", Json("null"))), Caller());
        var unfiltered = h.Sql.Reads[1];
        unfiltered.Request.GatewayParameters.ShouldBeNull();
        unfiltered.Request.Parameters.ShouldBeNull();
    }

    [Fact]
    public async Task UnusedParameter_StillExecutes()
    {
        var h = await Harness.CreateAsync();

        await h.WebSql.ExecuteQueryBufferedAsync(
            Request("SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region", ("r", "North")), Caller());

        h.Sql.Reads.ShouldHaveSingleItem().Request.GatewayParameters.ShouldBeNull();
    }

    [Theory]
    [InlineData("SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region LIMIT @n")]
    [InlineData("SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region ORDER BY region LIMIT @n")]
    public async Task LimitParameter_IsAcceptedLikeOnTables(string sql)
    {
        var h = await Harness.CreateAsync();

        await Should.NotThrowAsync(() => h.WebSql.ExecuteQueryBufferedAsync(Request(sql, ("n", Json("5"))), Caller()));
        h.Sql.Reads.ShouldHaveSingleItem();
    }

    [Theory]
    [InlineData("\"5\"")]
    [InlineData("-1")]
    [InlineData("2.5")]
    [InlineData("null")]
    [InlineData("99999999999")]
    public async Task LimitParameter_ThatIsNoRowCount_Is400SyntaxError_WithoutRead(string json)
    {
        var h = await Harness.CreateAsync();

        var ex = await Should.ThrowAsync<Exception>(() => h.WebSql.ExecuteQueryBufferedAsync(
            Request("SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region LIMIT @n", ("n", Json(json))), Caller()));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(400);
        mapped.Code.ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        h.Sql.Reads.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MaskedAggregatesOption_IsRefusedByExecutionAndDryRun_WithoutRead()
    {
        var h = await Harness.CreateAsync();
        var request = Request(RegionLiteralSql) with { MaskedAggregates = TrinoSqlEngine.MaskedAggregateMode.Null };

        foreach (var run in new Func<Task>[] { () => h.WebSql.ExecuteQueryBufferedAsync(request, Caller()), () => h.WebSql.DryRunAsync(request, Caller()) })
        {
            var ex = await Should.ThrowAsync<Exception>(run);
            SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
            Autheris.Tests.Unit.Governance.MaskedAggregatesOptionTests.AssertOptionRefused(mapped);
        }

        h.Sql.Reads.ShouldBeEmpty();
    }

    [Fact]
    public async Task ListParameterInWhere_Is400ListPosition_NotA500()
    {
        var h = await Harness.CreateAsync();

        var ex = await Should.ThrowAsync<Exception>(() => h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", Json("[\"North\",\"South\"]"))), Caller()));

        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(400);
        mapped.Code.ShouldBe(GovernedSqlErrorCodes.ListParamPosition);
        h.Sql.Reads.ShouldBeEmpty();
    }

    [Fact]
    public async Task BoundParameterOnAJoinedDimension_TravelsAsGatewayParameter_OnTheStarSchemaRead()
    {
        var h = await Harness.CreateAsync();

        await h.WebSql.ExecuteQueryBufferedAsync(
            Request("SELECT segment, MEASURE(revenue) AS u FROM semantic.metrics WHERE segment = @s GROUP BY segment", ("s", Json("\"retail\""))), Caller());

        var read = h.Sql.Reads.ShouldHaveSingleItem();
        read.Request.Sql.ShouldContain(" JOIN ");
        read.Request.Parameters.ShouldBeNull();
        read.Request.GatewayParameters.ShouldNotBeNull().Values.ShouldBe(["retail"]);
        read.Compiled.Sql.ShouldNotContain("retail");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InjectionAttemptInParameterValue_StaysOneBoundValue_AndNeverReachesTheSqlText()
    {
        var h = await Harness.CreateAsync();
        const string attack = "North' OR '1'='1";

        await h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", attack)), Caller());

        var read = h.Sql.Reads.ShouldHaveSingleItem();
        read.Request.GatewayParameters.ShouldNotBeNull().Values.ShouldBe([attack]);
        read.Request.Sql.ShouldNotContain("'1'='1");
        read.Request.Sql.ShouldNotContain(" OR ");
        read.Compiled.Sql.ShouldNotContain("'1'='1");
        read.Compiled.Sql.ShouldNotContain("North");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilteredCaller_GetsTheSameRowFilter_WithAndWithoutParameters()
    {
        var h = await Harness.CreateAsync();

        await h.WebSql.ExecuteQueryBufferedAsync(Request(RegionLiteralSql), Caller());
        await h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", Json("\"North\""))), Caller());

        h.Sql.Reads.Count.ShouldBe(2);
        foreach (var read in h.Sql.Reads)
        {
            read.Compiled.Parameters.ShouldContain(p => p.Origin == ParameterOrigin.Policy && Equals(p.Value, "web"));
        }

        static IEnumerable<object?> PolicyValues(Harness.PlannedRead r) =>
            r.Compiled.Parameters.Where(p => p.Origin == ParameterOrigin.Policy).Select(p => p.Value);
        PolicyValues(h.Sql.Reads[0]).ShouldBe(PolicyValues(h.Sql.Reads[1]));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ParameterOnMaskedColumn_IsRefusedLikeTheLiteral_WithoutRead()
    {
        var h = await Harness.CreateAsync();

        var literal = await Should.ThrowAsync<WebSqlPolicyException>(() => h.WebSql.ExecuteQueryBufferedAsync(Request(RegionLiteralSql), Caller(MaskedSid)));
        var bound = await Should.ThrowAsync<WebSqlPolicyException>(() => h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", "North")), Caller(MaskedSid)));

        bound.Code.ShouldBe(literal.Code);
        bound.Code.ShouldBe(MaskedAggregationException.ErrorCodeConst);
        h.Sql.Reads.ShouldBeEmpty();
    }

    // ---- #1760: dry run ----------------------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region")]
    [InlineData("SELECT region, MEASURE(revenue) AS u FROM semantic.metrics GROUP BY region")]
    [InlineData("SELECT segment, MEASURE(revenue) AS u FROM semantic.metrics GROUP BY segment")]
    public async Task DryRun_AdmitsASemanticStatement_WithCostAndMetadata(string sql)
    {
        var h = await Harness.CreateAsync();

        var dryRun = await h.WebSql.DryRunAsync(Request(sql), Caller());

        dryRun.EstimatedCost.ShouldBeGreaterThan(0);
        dryRun.Metadata.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        dryRun.Metadata.Certified.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DryRun_ReadsNoData_NoSourceNoAggregationNoCache()
    {
        var h = await Harness.CreateAsync();

        await h.WebSql.DryRunAsync(Request(RegionSql, ("r", "North")), Caller());
        await h.WebSql.DryRunAsync(Request("SELECT segment, MEASURE(revenue) AS u FROM semantic.metrics GROUP BY segment"), Caller());

        h.Sql.Reads.ShouldBeEmpty();
        h.Sql.Calls.ShouldBe(0);
    }

    public static TheoryData<string, string, (string, object?)[]> DeniedStatements() => new()
    {
        // No grant at all.
        { StrangerSid, "SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region", [] },
        // Masked grouping dimension.
        { MaskedSid, "SELECT region, MEASURE(revenue) AS u FROM semantic.orders_kpis GROUP BY region", [] },
        // Filter on a masked dimension through a bound parameter.
        { MaskedSid, "SELECT channel, MEASURE(revenue) AS u FROM semantic.orders_kpis WHERE region = @r GROUP BY channel", [("r", "North")] },
        // Unknown model (no existence oracle).
        { ReaderSid, "SELECT region, MEASURE(revenue) AS u FROM semantic.no_such_model GROUP BY region", [] },
        // Missing parameter.
        { ReaderSid, RegionSql, [] },
    };

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(DeniedStatements))]
    public async Task DryRun_OfADeniedStatement_RefusesExactlyLikeTheExecution_AndReadsNothing(string sid, string sql, (string, object?)[] parameters)
    {
        var h = await Harness.CreateAsync();

        var executed = await Should.ThrowAsync<Exception>(() => h.WebSql.ExecuteQueryBufferedAsync(Request(sql, parameters), Caller(sid)));
        var reads = h.Sql.Calls;
        var dryRun = await Should.ThrowAsync<Exception>(() => h.WebSql.DryRunAsync(Request(sql, parameters), Caller(sid)));

        dryRun.GetType().ShouldBe(executed.GetType());
        dryRun.Message.ShouldBe(executed.Message);
        SqlCompilerErrorMapper.TryMap(executed, out var executedMapping).ShouldBeTrue();
        SqlCompilerErrorMapper.TryMap(dryRun, out var dryRunMapping).ShouldBeTrue();
        executedMapping.Status.ShouldBeInRange(400, 499);
        dryRunMapping.Code.ShouldBe(executedMapping.Code);
        dryRunMapping.Status.ShouldBe(executedMapping.Status);
        h.Sql.Calls.ShouldBe(reads);
    }

    /// <summary>With a minimum group size, the largest value of a group is refused by the dry run as by the execution.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("region")]
    [InlineData("customer__segment")]
    public async Task DryRun_OfAnExtremeValue_IsRefusedLikeTheExecution(string dimension)
    {
        var h = await Harness.CreateAsync(minGroupSize: 5);
        var request = Request($"SELECT {dimension}, MEASURE(largest_order) AS u FROM semantic.metrics GROUP BY {dimension}");

        var executed = await Should.ThrowAsync<ArgumentException>(() => h.WebSql.ExecuteQueryBufferedAsync(request, Caller()));
        var dryRun = await Should.ThrowAsync<ArgumentException>(() => h.WebSql.DryRunAsync(request, Caller()));

        dryRun.Message.Split(" (Parameter")[0].ShouldBe(executed.Message.Split(" (Parameter")[0]);
        await Should.NotThrowAsync(async () => await (await Harness.CreateAsync()).WebSql.DryRunAsync(request, Caller()));
    }

    // ---- #1754 follow-up: semantic grant without base-table consent ----------------------------------------------------------------

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ProductSid)]
    [InlineData(MetricSid)]
    public async Task SemanticOnlyGrant_WithoutBaseTableConsent_RunsOverWebSql_LikeTheRestMetricQuery(string sid)
    {
        var h = await Harness.CreateAsync();

        await h.Metrics.QueryMetricsAsync(Caller(sid), new MetricQueryRequest(["revenue"], GroupBy: ["region"]));
        h.Sql.Reads.Count.ShouldBe(1);

        var result = await h.WebSql.ExecuteQueryBufferedAsync(Request(RegionSql, ("r", "North")), Caller(sid));
        result.Columns.ShouldBe(["region", "u"]);
        h.Sql.Reads.Count.ShouldBe(2);

        var dryRun = await h.WebSql.DryRunAsync(Request(RegionSql, ("r", "North")), Caller(sid));
        dryRun.Metadata.Backend.ShouldBe(SemanticBackendKind.SqlEngine);
        h.Sql.Reads.Count.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticOnlyGrant_NeverOpensTheBaseTableToRawWebSql()
    {
        var h = await Harness.CreateAsync();

        await Should.ThrowAsync<Exception>(() => h.Rewriter.RewriteCoreAsync(
            "SELECT region, amount FROM pg.public.orders", Caller(ProductSid), "pg", dmlContext: null, CancellationToken.None));
        await Should.ThrowAsync<Exception>(() => h.Rewriter.RewriteCoreAsync(
            "SELECT region, amount FROM pg.public.orders", Caller(MetricSid), "pg", dmlContext: null, CancellationToken.None));
    }

    /// <summary>The real pipeline against a SQL service that checks the executor's parameter contract and compiles, but reads nothing.</summary>
    private sealed class Harness
    {
        public required SemanticWebSqlExecutionService WebSql { get; init; }

        public required ContractSqlService Sql { get; init; }

        public required SemanticMetricQueryService Metrics { get; init; }

        public required GovernedSqlRewriter Rewriter { get; init; }

        public sealed record PlannedRead(GovernedSqlQueryRequest Request, CompiledSql Compiled);

        public static async Task<Harness> CreateAsync(int minGroupSize = 1)
        {
            var opts = Options.Create(new GatewayOptions
            {
                WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "pg" }
            });

            var orders = Table(OrdersId, ("order_id", "int"), ("customer_id", "int"), ("region", "varchar"), ("channel", "varchar"), ("amount", "decimal(18,2)"), ("order_date", "date"));
            var customers = Table(CustomersId, ("customer_id", "int"), ("segment", "varchar"));
            var metaRepo = new InMemoryTableMetadataRepository(orders, customers);

            var rowFiltered = Grant(OrdersId, ReaderSid, ColumnAccessLevel.Clear, "order_id", "customer_id", "region", "channel", "amount", "order_date");
            rowFiltered.RowFilters = [new ConsentRowFilter { ColumnName = "channel", Operator = "EQ", ValueType = "string", ValueJson = "\"web\"" }];
            var maskedRegion = Grant(OrdersId, MaskedSid, ColumnAccessLevel.Clear, "order_id", "customer_id", "channel", "amount", "order_date");
            maskedRegion.ColumnRules = [.. maskedRegion.ColumnRules, new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Mask }];
            var consentRepo = new InMemoryConsentRepository(
                rowFiltered,
                maskedRegion,
                Grant(CustomersId, ReaderSid, ColumnAccessLevel.Clear, "customer_id", "segment"),
                Grant(CustomersId, MaskedSid, ColumnAccessLevel.Clear, "customer_id", "segment"),
                Grant(Autheris.Application.Products.ProductSource.ObjectOf(SemanticVirtualTables.Domain, "orders_kpis"), ProductSid, ColumnAccessLevel.Clear, "region", "amount", "order_date"),
                Grant(new TableIdentifier("metric", "default", "metric:revenue"), MetricSid, ColumnAccessLevel.Clear, "region", "amount", "order_date"));
            var auditRepo = new InMemoryAuditLogRepository();
            var resolution = new ConsentResolutionService(new RowFilterSqlBuilder());
            var pdp = new AccessDecisionPoint(opts, resolution, consentRepo, new NullConsentCacheService(), typedPolicies: GovernedTestSupport.TypedPolicies());

            var catalog = new InMemorySemanticCatalog(opts);
            var ingestion = new DbtSemanticManifestIngestionService(
                catalog,
                NullLogger<DbtSemanticManifestIngestionService>.Instance,
                metaRepo,
                gatewayOptions: opts,
                consentRepository: consentRepo);
            await ingestion.ParseAndIngestAsync(ManifestJson);

            var analyticsOpts = Options.Create(new AnalyticsOptions { MinimumGroupSize = minGroupSize, Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = minGroupSize } });
            var rewriter = new GovernedSqlRewriter(
                opts,
                consentResolution: resolution,
                tableRepository: metaRepo,
                consentRepository: consentRepo,
                policyFactory: GovernedTestSupport.PolicyFactory(metaRepo),
                typedPolicies: GovernedTestSupport.TypedPolicies(),
                analyticsOptions: analyticsOpts,
                accessDecisionPoint: pdp);
            var sql = new ContractSqlService(rewriter);
            var aggregation = new GovernedAggregationService(metaRepo, auditRepo, pdp, sqlExecutionService: sql, analyticsOptions: analyticsOpts);
            var metrics = new SemanticMetricQueryService(
                catalog,
                aggregation,
                metaRepo,
                auditRepo,
                pdp,
                consentRepository: consentRepo,
                gatewayOptions: opts,
                sqlExecutionService: sql,
                analyticsOptions: analyticsOpts);

            return new Harness { WebSql = new SemanticWebSqlExecutionService(catalog, metrics, opts), Sql = sql, Metrics = metrics, Rewriter = rewriter };
        }

        private static TableMetadata Table(TableIdentifier id, params (string Name, string Type)[] columns) => new()
        {
            Identifier = id,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "PostgreSQL",
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.Table
            },
            Columns = columns.Select(c => new TableColumn { ColumnName = c.Name, DataType = c.Type }).ToList()
        };

        private static Consent Grant(TableIdentifier table, string sid, ColumnAccessLevel level, params string[] columns) => new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = table,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(sid),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30),
            ColumnRules = columns.Select(c => new ConsentColumnRule { ColumnName = c, AccessLevel = level }).ToList()
        };
    }

    /// <summary>
    /// Checks every request against the parameter contract of the governed executor (client names, gateway names and scalars, name
    /// normalization) and compiles it with the governed rewriter; returns no rows and contacts no source.
    /// </summary>
    private sealed class ContractSqlService(GovernedSqlRewriter rewriter) : IGovernedSqlExecutionService
    {
        public List<Harness.PlannedRead> Reads { get; } = [];

        public int Calls { get; private set; }

        public async Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            Calls++;
            GovernedSqlExecutionService.EnsureClientParameterNames(request.Parameters, request.PlannedTableRead);
            var bindNames = GovernedSqlExecutionService.MergeGatewayParameters(request);
            var sql = GovernedSqlExecutionService.NormalizeClientParameters(request.Sql, bindNames, request.GatewayParameters, out _);
            var rewrite = await rewriter.RewriteCoreAsync(
                sql,
                user,
                request.DataSourceName,
                dmlContext: null,
                ct,
                plannedTableRead: request.PlannedTableRead,
                gatewayLikePatternParameters: GovernedSqlExecutionService.GatewayParameterAliases(request.GatewayParameters),
                transport: request.Transport,
                plannedTableDecisions: request.PlannedTableDecisions,
                plannedMinGroupSize: request.PlannedMinGroupSize,
                enforceStepUp: false).ConfigureAwait(false);
            Reads.Add(new Harness.PlannedRead(request, rewrite.Compiled));
            return new GovernedSqlResult(rewrite.Compiled.Sql, [], [], 0, 1);
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }
}
