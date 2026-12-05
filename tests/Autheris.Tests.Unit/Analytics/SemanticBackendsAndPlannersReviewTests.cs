namespace Autheris.Tests.Unit.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class SemanticBackendsAndPlannersReviewTests
{
    private static readonly TenantId DefaultTenant = new("tenant-review");

    private static ClaimsPrincipal MakeCaller(string sid = "S-1-5-21-REVIEW-1") =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.Name, sid),
            new Claim(ClaimTypes.Role, "Analyst"),
            new Claim("tenant_id", DefaultTenant.Value)
        ], "TestAuth"));

    // ------------------------------------------------------------------ 1. Single-model WHERE rewrite & Governance

    [Fact]
    public async Task SingleModelWhere_TimeGrainFilter_YieldsEqualResultsToJoinedPlan_AndRewritesWithDateTrunc()
    {
        var ordersModel = new DbtSemanticModel(
            "orders", "Orders", "sqlsrv.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions:
            [
                new DbtDimension("order_date", "time", null, TimeGranularity: "day", AllowedTimeGranularities: ["day", "month"], Expr: "order_dt"),
                new DbtDimension("status", "categorical", null)
            ]);
        var customersModel = new DbtSemanticModel(
            "customers", "Customers", "sqlsrv.dbo.customers",
            Entities: [new DbtEntity("customer_id", "primary")],
            Measures: [],
            Dimensions: [new DbtDimension("region", "categorical", null)]);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["status", "region"], ["revenue"], new Dictionary<string, string>());

        var ordersTable = MakeTable("sqlsrv", "dbo", "orders", [("order_id", "int"), ("customer_id", "int"), ("order_dt", "date"), ("status", "varchar"), ("amount", "decimal")]);
        var customersTable = MakeTable("sqlsrv", "dbo", "customers", [("customer_id", "int"), ("region", "varchar")]);

        var sampleOrders = new (int OrderId, int CustId, string OrderDt, string Status, decimal Amount)[]
        {
            (1, 10, "2024-02-28", "paid", 999m),
            (2, 10, "2024-03-01", "paid", 100m),
            (3, 10, "2024-03-15", "paid", 250m),
            (4, 20, "2024-03-31", "paid", 50m),
            (5, 20, "2024-04-01", "paid", 888m)
        };

        var sqlService = new RecordingSqlService(sql =>
        {
            IEnumerable<(int OrderId, int CustId, string OrderDt, string Status, decimal Amount)> rows = sampleOrders;
            if (sql.Contains("DATE_TRUNC('month', m0.\"order_dt\")", StringComparison.OrdinalIgnoreCase) &&
                sql.Contains("'2024-03-01'", StringComparison.Ordinal))
            {
                rows = rows.Where(r => r.OrderDt.StartsWith("2024-03", StringComparison.Ordinal));
            }
            else if (sql.Contains("m0.\"order_dt\"", StringComparison.OrdinalIgnoreCase) &&
                     sql.Contains("'2024-03-01'", StringComparison.Ordinal))
            {
                rows = rows.Where(r => r.OrderDt == "2024-03-01");
            }

            if (sql.Contains("GROUP BY m0.\"status\"", StringComparison.OrdinalIgnoreCase))
            {
                var grouped = rows.GroupBy(r => r.Status)
                    .Select(g => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["status"] = g.Key,
                        ["revenue"] = g.Sum(x => x.Amount),
                        ["__autheris_group_count"] = (long)g.Count()
                    })
                    .ToList();
                return new GovernedSqlResult(sql, ["status", "revenue", "__autheris_group_count"], grouped, grouped.Count, 1);
            }

            return new GovernedSqlResult(sql, [], [], 0, 1);
        });

        var noMinOpts = Options.Create(new AnalyticsOptions { Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = 1 } });
        var backend = new SqlEngineSemanticBackend(new ThrowingAggregationService(), sqlService, analyticsOptions: noMinOpts);
        var where = new TableFilterClause("metric_time__month = '2024-03-01'", new Dictionary<string, object?>(), ["metric_time__month"]);

        var singlePlan = new SemanticQueryPlan(
            AnchorModel: ordersModel,
            InvolvedModels: [ordersModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["orders"] = ordersTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase) { ["revenue"] = new(ordersModel, ordersModel.Measures[0]) },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["status"] = "orders", ["metric_time__month"] = "orders" },
            GroupByDimensions: ["status"],
            TimeGranularity: null,
            Where: where,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: 1,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(),
            HasMetricScopedConsent: false,
            ManifestVersion: "1.12");

        var joinedPlan = singlePlan with
        {
            InvolvedModels = [ordersModel, customersModel],
            ResolvedTables = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = ordersTable,
                ["customers"] = customersTable
            },
            Joins = [new SemanticModelJoin("orders", "customers", "customer_id", "customer_id", "customer_id", "LEFT")]
        };

        var singleRes = await backend.ExecuteAsync(MakeCaller(), DefaultTenant, singlePlan);
        var joinedRes = await backend.ExecuteAsync(MakeCaller(), DefaultTenant, joinedPlan);

        sqlService.CapturedSqls.Count.ShouldBe(2);
        sqlService.CapturedSqls[0].ShouldContain("DATE_TRUNC('month', m0.\"order_dt\")");
        sqlService.CapturedSqls[1].ShouldContain("DATE_TRUNC('month', m0.\"order_dt\")");
        singleRes.Groups.ShouldHaveSingleItem().Aggregates["revenue"].ShouldBe(400m);
        joinedRes.Groups.ShouldHaveSingleItem().Aggregates["revenue"].ShouldBe(400m);

        // Also verify single-model aggregation rewrite applies DATE_TRUNC('month', order_dt) while keeping physical ReferencedColumns.
        var capturingAgg = new CapturingAggregationService();
        var aggBackend = new SqlEngineSemanticBackend(capturingAgg, sqlService: null, analyticsOptions: noMinOpts);
        await aggBackend.ExecuteAsync(MakeCaller(), DefaultTenant, singlePlan);

        capturingAgg.LastQuery.ShouldNotBeNull();
        capturingAgg.LastQuery!.Where!.SqlPredicate.ShouldContain("DATE_TRUNC('month', order_dt)");
        capturingAgg.LastQuery.Where.ReferencedColumns.ShouldBe(["order_dt"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SingleModelWhere_ExpressionAndTimeGrain_RetainPhysicalReferencedColumnsAndFailClosedOnMaskedOrDenied()
    {
        var ordersModel = new DbtSemanticModel(
            "orders", "Orders", "sqlsrv.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions:
            [
                new DbtDimension("norm_name", "categorical", null, Expr: "lower(secret_name)"),
                new DbtDimension("order_date", "time", null, TimeGranularity: "day", Expr: "order_dt")
            ]);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["norm_name"], ["revenue"], new Dictionary<string, string>());
        var ordersTable = MakeTable("sqlsrv", "dbo", "orders", [("order_id", "int"), ("secret_name", "varchar"), ("order_dt", "date"), ("amount", "decimal")]);

        var maskedDecision = TableAccessDecision.Allowed(
            ordersTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = ColumnAccessLevel.Clear,
                ["secret_name"] = ColumnAccessLevel.Mask,
                ["order_dt"] = ColumnAccessLevel.Mask,
                ["amount"] = ColumnAccessLevel.Clear
            }) with { EvaluatedByPdp = true };

        var deniedDecision = TableAccessDecision.Allowed(
            ordersTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = ColumnAccessLevel.Clear,
                ["secret_name"] = ColumnAccessLevel.Deny,
                ["order_dt"] = ColumnAccessLevel.Deny,
                ["amount"] = ColumnAccessLevel.Clear
            }) with { EvaluatedByPdp = true };

        var exprWhere = new TableFilterClause(
            "norm_name = @p0 AND metric_time__month = @p1",
            new Dictionary<string, object?> { ["p0"] = "alice", ["p1"] = "2024-03-01" },
            ["norm_name", "metric_time__month"])
        {
            ConstrainedColumns = ["norm_name", "metric_time__month"],
            TrinoSqlFactory = _ => "norm_name = @p0 AND metric_time__month = @p1"
        };

        var planMasked = new SemanticQueryPlan(
            AnchorModel: ordersModel,
            InvolvedModels: [ordersModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["orders"] = ordersTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase) { ["revenue"] = new(ordersModel, ordersModel.Measures[0]) },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["norm_name"] = "orders", ["metric_time__month"] = "orders" },
            GroupByDimensions: [],
            TimeGranularity: null,
            Where: exprWhere,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: 1,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase) { ["orders"] = maskedDecision },
            HasMetricScopedConsent: false,
            ManifestVersion: "1.12");

        // 1. Single-model aggregation path rewrites ReferencedColumns & ConstrainedColumns to real physical columns (not lower(secret_name)) and fails closed.
        var capturingAgg = new CapturingAggregationService();
        var aggBackendNoSql = new SqlEngineSemanticBackend(capturingAgg, sqlService: null);
        await aggBackendNoSql.ExecuteAsync(MakeCaller(), DefaultTenant, planMasked);

        var rewrittenWhere = capturingAgg.LastQuery!.Where!;
        rewrittenWhere.ReferencedColumns.ShouldContain("secret_name");
        rewrittenWhere.ReferencedColumns.ShouldContain("order_dt");
        rewrittenWhere.ReferencedColumns.ShouldNotContain("lower(secret_name)");
        rewrittenWhere.ReferencedColumns.ShouldNotContain(c => c.Contains("DATE_TRUNC", StringComparison.OrdinalIgnoreCase));
        rewrittenWhere.ConstrainedColumns.ShouldNotBeNull();
        rewrittenWhere.ConstrainedColumns!.ShouldContain("secret_name");
        rewrittenWhere.ConstrainedColumns.ShouldContain("order_dt");
        rewrittenWhere.ConstrainedColumns.ShouldNotContain("lower(secret_name)");

        // 2. Real GovernedAggregationService rejects the rewritten single-model query on masked & denied underlying columns.
        var metaRepo = new InMemoryTableMetadataRepository(ordersTable);
        var realAgg = new GovernedAggregationService(metaRepo, new InMemoryAuditLogRepository(), new FixedPdp(maskedDecision));
        var backendWithRealAgg = new SqlEngineSemanticBackend(realAgg, sqlService: null);

        await Should.ThrowAsync<MaskedAggregationException>(() =>
            backendWithRealAgg.ExecuteAsync(MakeCaller(), DefaultTenant, planMasked));

        var planDenied = planMasked with
        {
            TableDecisions = new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase) { ["orders"] = deniedDecision }
        };
        await Should.ThrowAsync<AggregationColumnUnavailableException>(() =>
            backendWithRealAgg.ExecuteAsync(MakeCaller(), DefaultTenant, planDenied));

        // 3. SQL expression path also routes expression-backed Where and fails closed before SQL execution.
        var sqlExec = new RecordingSqlService(_ => throw new InvalidOperationException("SQL execution must not run."));
        var sqlBackend = new SqlEngineSemanticBackend(new ThrowingAggregationService(), sqlExec);

        await Should.ThrowAsync<MaskedAggregationException>(() =>
            sqlBackend.ExecuteAsync(MakeCaller(), DefaultTenant, planMasked));
        await Should.ThrowAsync<AggregationColumnUnavailableException>(() =>
            sqlBackend.ExecuteAsync(MakeCaller(), DefaultTenant, planDenied));
        sqlExec.CapturedSqls.ShouldBeEmpty();
    }

    // ------------------------------------------------------------------ 2. QualifyAllIdentifiers tokenizer unification

    [Theory]
    [InlineData("CAST(x AS DATE)", "(CAST(m0.\"x\" AS DATE))")]
    [InlineData("CAST(created_at AS TIMESTAMP)", "(CAST(m0.\"created_at\" AS TIMESTAMP))")]
    [InlineData("date '2024-01-01'", "(date '2024-01-01')")]
    [InlineData("\"a b\"", "(\"a b\")")]
    [InlineData("\"a b\" + x", "(\"a b\" + m0.\"x\")")]
    [InlineData("`a b` + x", "(`a b` + m0.\"x\")")]
    [InlineData("1e5", "(1e5)")]
    [InlineData("amount * 1e5 + 1.5e-3", "(m0.\"amount\" * 1e5 + 1.5e-3)")]
    [InlineData("0x1F", "(0x1F)")]
    [InlineData("flags + 0x1F", "(m0.\"flags\" + 0x1F)")]
    [InlineData("x IS DISTINCT FROM y", "(m0.\"x\" IS DISTINCT FROM m0.\"y\")")]
    [InlineData("CASE WHEN x > 0 THEN CURRENT_DATE ELSE INTERVAL '7' DAY END", "(CASE WHEN m0.\"x\" > 0 THEN CURRENT_DATE ELSE INTERVAL '7' DAY END)")]
    [InlineData("EXTRACT(YEAR FROM created_at)", "(EXTRACT(YEAR FROM m0.\"created_at\"))")]
    public void FormatColumnExpression_QualifiesColumnIdentifiersOnly_PreservingTypesLiteralsAndQuotes(string expr, string expected)
    {
        var actual = SemanticSqlColumnQualifier.FormatColumnExpression("m0", expr);
        actual.ShouldBe(expected);
    }

    [Fact]
    public void Rewrite_SkipsNumericExponentsAndHexLiterals_WhenMappingsContainMatchingSuffixes()
    {
        var mappings = new Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget>(StringComparer.OrdinalIgnoreCase)
        {
            ["e5"] = new("m0", "e5"),
            ["x1F"] = new("m0", "x1F"),
            ["amount"] = new("m0", "amount")
        };

        var rewritten = SemanticSqlColumnQualifier.Rewrite("amount > 1e5 AND flags <> 0x1F", mappings);
        rewritten.ShouldBe("m0.\"amount\" > 1e5 AND flags <> 0x1F");
    }

    // ------------------------------------------------------------------ 3. FiltersEquivalent token-aware comparison

    [Fact]
    public void FiltersEquivalent_RejectsDifferingLiteralCase_LiteralWhitespace_EntityPrefixes_AndUnreachableRefs()
    {
        var orders = new DbtSemanticModel(
            "orders", "", "sqlsrv.dbo.orders",
            [new DbtEntity("order", "primary", Expr: "order_id"), new DbtEntity("customer", "foreign", Expr: "customer_id"), new DbtEntity("store", "foreign", Expr: "store_id")],
            [new DbtMeasure("revenue", "sum", "amount", null)],
            [new DbtDimension("status", "categorical", null)]);
        var customers = new DbtSemanticModel(
            "customers", "", "sqlsrv.dbo.customers",
            [new DbtEntity("customer", "primary", Expr: "customer_id")],
            [],
            [new DbtDimension("region", "categorical", null)]);
        var stores = new DbtSemanticModel(
            "stores", "", "sqlsrv.dbo.stores",
            [new DbtEntity("store", "primary", Expr: "store_id")],
            [],
            [new DbtDimension("region", "categorical", null)]);
        var allModels = new[] { orders, customers, stores };

        // Negative: literal case difference
        MetricViewConsistencyChecker.FiltersEquivalent("status = 'Active'", "status = 'active'", orders, allModels).ShouldBeFalse();

        // Negative: whitespace inside literal
        MetricViewConsistencyChecker.FiltersEquivalent("status = 'a  b'", "status = 'a b'", orders, allModels).ShouldBeFalse();
        MetricViewConsistencyChecker.FiltersEquivalent("status = 'Active '", "status = 'Active'", orders, allModels).ShouldBeFalse();

        // Negative: differing entity prefixes on same-named dimension
        MetricViewConsistencyChecker.FiltersEquivalent(
            "{{ Dimension('store__region') }} = 'EU'",
            "{{ Dimension('customer__region') }} = 'EU'",
            orders,
            allModels).ShouldBeFalse();

        // Negative: unreachable reference
        MetricViewConsistencyChecker.FiltersEquivalent(
            "{{ Dimension('missing__region') }} = 'EU'",
            "{{ Dimension('missing__region') }} = 'EU'",
            orders,
            allModels).ShouldBeFalse();

        // Positive counter-tests: case-insensitive outside literals, outer whitespace/parens, matching entity prefix
        MetricViewConsistencyChecker.FiltersEquivalent("STATUS = 'Active'", "(  status  =  'Active' )", orders, allModels).ShouldBeTrue();
        MetricViewConsistencyChecker.FiltersEquivalent("{{ Dimension('customer__region') }} = 'EU'", "customer__region = 'EU'", orders, allModels).ShouldBeTrue();
    }

    // ------------------------------------------------------------------ 4. Multi-fact filter-only joined dimension

    [Fact]
    public async Task MultiFactMerge_FilterOnlyDimensionFromJoinedModel_JoinsDimensionModelInEachLeg()
    {
        var orders = new DbtSemanticModel(
            "orders", "Orders", "sqlsrv.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer", "foreign", Expr: "customer_id")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions: [new DbtDimension("order_date", "time", null, TimeGranularity: "month", Expr: "order_dt")]);
        var returns = new DbtSemanticModel(
            "returns", "Returns", "sqlsrv.dbo.returns",
            Entities: [new DbtEntity("return_id", "primary"), new DbtEntity("customer", "foreign", Expr: "customer_id")],
            Measures: [new DbtMeasure("refund_amount", "sum", "refund_amt", null)],
            Dimensions: [new DbtDimension("return_date", "time", null, TimeGranularity: "month", Expr: "return_dt")]);
        var customers = new DbtSemanticModel(
            "customers", "Customers", "sqlsrv.dbo.customers",
            Entities: [new DbtEntity("customer", "primary", Expr: "customer_id")],
            Measures: [],
            Dimensions: [new DbtDimension("region", "categorical", null)]);

        var refundRate = new DbtMetric("refund_rate", "ratio", null, null, null, null, ["metric_time__month"], ["refund_amount", "revenue"], new Dictionary<string, string>());
        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [refundRate.Name] = refundRate };

        var joinPlan = SemanticEntityJoinPlanner.BuildPlan(
            [refundRate],
            [orders, returns, customers],
            catalog,
            groupByDimensions: ["metric_time__month"],
            filterColumns: ["customer__region"]);

        var sqlService = new RecordingSqlService(sql =>
        {
            if (sql.Contains("\"returns\"", StringComparison.OrdinalIgnoreCase))
            {
                return new GovernedSqlResult(
                    sql,
                    ["metric_time__month", "refund_amount", "__autheris_group_count"],
                    [new Dictionary<string, object?> { ["metric_time__month"] = "2024-03-01", ["refund_amount"] = 25m, ["__autheris_group_count"] = 6L }],
                    1, 1);
            }

            return new GovernedSqlResult(
                sql,
                ["metric_time__month", "revenue", "__autheris_group_count"],
                [new Dictionary<string, object?> { ["metric_time__month"] = "2024-03-01", ["revenue"] = 100m, ["__autheris_group_count"] = 6L }],
                1, 1);
        });

        var plan = new SemanticQueryPlan(
            AnchorModel: joinPlan.AnchorModel,
            InvolvedModels: joinPlan.InvolvedModels,
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = MakeTable("sqlsrv", "dbo", "orders", [("order_id", "int"), ("customer_id", "int"), ("order_dt", "date"), ("amount", "decimal")]),
                ["returns"] = MakeTable("sqlsrv", "dbo", "returns", [("return_id", "int"), ("customer_id", "int"), ("return_dt", "date"), ("refund_amt", "decimal")]),
                ["customers"] = MakeTable("sqlsrv", "dbo", "customers", [("customer_id", "int"), ("region", "varchar")])
            },
            Joins: joinPlan.Joins,
            RequestedMetrics: [refundRate],
            AllMetrics: joinPlan.AllDependencyMetrics,
            RequiredMeasures: joinPlan.RequiredMeasures,
            DimensionToModel: joinPlan.DimensionToModel,
            GroupByDimensions: ["metric_time__month"],
            TimeGranularity: "month",
            Where: new TableFilterClause("customer__region = 'EU'", new Dictionary<string, object?>(), ["customer__region"]),
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var noMinOpts = Options.Create(new AnalyticsOptions { Privacy = new AnalyticsPrivacyOptions { DefaultMinGroupSize = 1 } });
        var backend = new SqlEngineSemanticBackend(new ThrowingAggregationService(), sqlService, analyticsOptions: noMinOpts);
        var backendResult = await backend.ExecuteAsync(MakeCaller(), DefaultTenant, plan);

        sqlService.CapturedSqls.Count.ShouldBe(2);
        sqlService.CapturedSqls.ShouldAllBe(sql =>
            Regex.IsMatch(
                sql,
                @"JOIN ""sqlsrv""\.""dbo""\.""customers""\s+(m\d+)\s+ON\s+m\d+\.""customer_id""\s*=\s*\1\.""customer_id"".*WHERE\s+\1\.""region""\s*=\s*'EU'",
                RegexOptions.IgnoreCase));
        backendResult.Groups.ShouldHaveSingleItem();
        backendResult.Groups[0].Aggregates["revenue"].ShouldBe(100m);
        backendResult.Groups[0].Aggregates["refund_amount"].ShouldBe(25m);
    }

    // ------------------------------------------------------------------ 5. Derived expression bounds, AST caching, overflow

    [Fact]
    public void DerivedExpressionParser_Rejects100kTermExpressionCleanly_AndHandlesDecimalOverflowWithoutCrash()
    {
        var hundredKExpr = string.Join("+", Enumerable.Repeat("a", 100_000));
        var lengthEx = Should.Throw<SemanticMetricExpressionException>(() => SemanticMetricExpressionParser.Parse(hundredKExpr));
        lengthEx.ErrorCode.ShouldBe(SemanticMetricExpressionException.SyntaxInvalidCode);

        // Dense expression within character limit that still exceeds token/node cap is also rejected cleanly.
        var denseExpr = string.Join("+", Enumerable.Repeat("a", 1500));
        var nodeEx = Should.Throw<SemanticMetricExpressionException>(() => SemanticMetricExpressionParser.Parse(denseExpr));
        nodeEx.ErrorCode.ShouldBe(SemanticMetricExpressionException.SyntaxInvalidCode);

        // Overflow in arithmetic or double->decimal conversion maps cleanly to null instead of throwing OverflowException.
        var overflowValues = new Dictionary<string, object?>
        {
            ["huge"] = decimal.MaxValue,
            ["dbl"] = double.MaxValue
        };
        SemanticMetricExpressionParser.EvaluateDecimal("huge * 2", overflowValues).ShouldBeNull();
        SemanticMetricExpressionParser.EvaluateDecimal("huge + 1", overflowValues).ShouldBeNull();
        SemanticMetricExpressionParser.EvaluateDecimal("dbl * 1", overflowValues).ShouldBeNull();

        // AST caching returns identical cached instance for repeated Parse calls and EnrichRows evaluates cleanly.
        var ast1 = SemanticMetricExpressionParser.Parse("huge * 0.5 + 1");
        var ast2 = SemanticMetricExpressionParser.Parse("huge * 0.5 + 1");
        ReferenceEquals(ast1, ast2).ShouldBeTrue();

        var derived = new DbtMetric("scaled", "derived", null, null, null, "a * 2", [], ["a"], new Dictionary<string, string>());
        var allMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { ["scaled"] = derived };
        var rows = new List<AggregationGroupRow>
        {
            new(new Dictionary<string, object?> { ["g"] = "1" }, 5, new Dictionary<string, object?> { ["a"] = 10m }),
            new(new Dictionary<string, object?> { ["g"] = "2" }, 5, new Dictionary<string, object?> { ["a"] = decimal.MaxValue })
        };
        var (enriched, _) = SemanticMetricEvaluator.EnrichRows(rows, null, allMetrics, [], ["g"]);
        enriched[0].Aggregates["scaled"].ShouldBe(20m);
        enriched[1].Aggregates["scaled"].ShouldBeNull();
    }

    // ------------------------------------------------------------------ 6. Join planner silent fallbacks & tokenized TypeParams

    [Fact]
    public void JoinPlanner_RejectsUnresolvedMetricReference_AndAmbiguousUnprefixedDimension()
    {
        var orders = new DbtSemanticModel(
            "orders", "", "sqlsrv.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary"), new DbtEntity("customer_id", "foreign"), new DbtEntity("store_id", "foreign")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions: [new DbtDimension("status", "categorical", null)]);
        var customers = new DbtSemanticModel(
            "customers", "", "sqlsrv.dbo.customers",
            Entities: [new DbtEntity("customer", "primary", Expr: "customer_id"), new DbtEntity("customer_id", "unique")],
            Measures: [],
            Dimensions: [new DbtDimension("region", "categorical", null)]);
        var stores = new DbtSemanticModel(
            "stores", "", "sqlsrv.dbo.stores",
            Entities: [new DbtEntity("store", "primary", Expr: "store_id"), new DbtEntity("store_id", "unique")],
            Measures: [],
            Dimensions: [new DbtDimension("region", "categorical", null)]);
        var models = new[] { orders, customers, stores };

        var revMetric = new DbtMetric("total_revenue", "simple", null, null, null, null, ["status"], ["revenue"], new Dictionary<string, string>());

        // 1. Unresolved input metric in derived/ratio/simple throws ArgumentException instead of defaulting to SUM(<ref>) on allModels[0].
        var badDerived = new DbtMetric(
            "bad_derived", "derived", null, null, null, "a + 1", [], [], new Dictionary<string, string>(),
            InputMetrics: [new DbtMetricInput("nonexistent_metric", Alias: "a")]);
        var badRatio = new DbtMetric(
            "bad_ratio", "ratio", null, null, null, null, [], [], new Dictionary<string, string>(),
            Numerator: new DbtMetricInput("total_revenue"),
            Denominator: new DbtMetricInput("missing_denom"));
        var badSimple = new DbtMetric(
            "bad_simple", "simple", null, null, null, null, [], ["typo_measure"], new Dictionary<string, string>());
        var badLegacyDerived = new DbtMetric(
            "bad_legacy_derived", "derived", null, null, null, "revenue + missing_ref", [], [], new Dictionary<string, string>());

        var catalog = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase)
        {
            [revMetric.Name] = revMetric,
            [badDerived.Name] = badDerived,
            [badRatio.Name] = badRatio,
            [badSimple.Name] = badSimple,
            [badLegacyDerived.Name] = badLegacyDerived
        };

        Should.Throw<ArgumentException>(() => SemanticEntityJoinPlanner.BuildPlan([badDerived], models, catalog));
        Should.Throw<ArgumentException>(() => SemanticEntityJoinPlanner.BuildPlan([badRatio], models, catalog));
        Should.Throw<ArgumentException>(() => SemanticEntityJoinPlanner.BuildPlan([badSimple], models, catalog));
        Should.Throw<ArgumentException>(() => SemanticEntityJoinPlanner.BuildPlan([badLegacyDerived], models, catalog));
        Should.Throw<ArgumentException>(() => SemanticMetricUnitPlanner.Plan([badDerived], models, catalog));
        Should.Throw<ArgumentException>(() => SemanticMetricUnitPlanner.Plan([badSimple], models, catalog));

        // 2. Ambiguous unprefixed dimension throws ArgumentException asking for entity__dim.
        var ambigGroupEx = Should.Throw<ArgumentException>(() =>
            SemanticEntityJoinPlanner.BuildPlan([revMetric], models, catalog, groupByDimensions: ["region"]));
        ambigGroupEx.Message.ShouldContain("entity__");

        var ambigFilterEx = Should.Throw<ArgumentException>(() =>
            SemanticEntityJoinPlanner.BuildPlan([revMetric], models, catalog, filterColumns: ["region"]));
        ambigFilterEx.Message.ShouldContain("entity__");

        // Counter-test: entity-prefixed dimension resolves cleanly to the requested model.
        var qualifiedPlan = SemanticEntityJoinPlanner.BuildPlan([revMetric], models, catalog, groupByDimensions: ["store__region"]);
        qualifiedPlan.DimensionToModel["store__region"].ShouldBe("stores");

        // 3. Long TypeParams across many catalog metrics resolves via tokenized matching without regex timeouts.
        var manyCatalog = new Dictionary<string, DbtMetric>(catalog, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < 200; i++)
        {
            manyCatalog[$"metric_{i}"] = new DbtMetric($"metric_{i}", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());
        }

        var complexDerived = new DbtMetric(
            "complex_derived", "derived", null, null, null,
            string.Join(" + ", Enumerable.Repeat("total_revenue", 100)),
            [], [], new Dictionary<string, string>());
        manyCatalog[complexDerived.Name] = complexDerived;

        var complexPlan = SemanticEntityJoinPlanner.BuildPlan([complexDerived], models, manyCatalog);
        complexPlan.RequiredMeasures.ContainsKey("revenue").ShouldBeTrue();
    }

    // ------------------------------------------------------------------ 7. Databricks metric view NULL/missing count fail-closed

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksMetricViewBackend_WhenMinGroupSizeAboveOneAndGroupCountNullOrMissing_SuppressesRowFailClosed()
    {
        var mvModel = new DbtSemanticModel(
            "sales_mv", "Sales MV", "dbx.analytics.sales_mv",
            Entities: [],
            Measures:
            [
                new DbtMeasure("mv_revenue", "sum", "mv_revenue", null),
                new DbtMeasure("row_count", "count", "row_count", null)
            ],
            Dimensions: [new DbtDimension("region", "categorical", null)]);

        var mvTable = new TableMetadata
        {
            Identifier = new TableIdentifier("dbx", "analytics", "sales_mv"),
            Table = new Table
            {
                SchemaName = "analytics",
                TableName = "sales_mv",
                IsActive = true,
                ObjectKind = DiscoveryObjectKind.MetricView,
                MetricViewCountMeasure = "row_count"
            },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "mv_revenue", DataType = "decimal(18,2)", Role = MetricViewColumnRole.Measure },
                new TableColumn { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
            ]
        };

        var fakeSql = new RecordingSqlService(sql => new GovernedSqlResult(
            sql,
            ["region", "mv_revenue", "__autheris_group_count"],
            [
                new Dictionary<string, object?> { ["region"] = "EU", ["mv_revenue"] = 500m, ["__autheris_group_count"] = 6L },
                new Dictionary<string, object?> { ["region"] = "NULL_GROUP", ["mv_revenue"] = 99m, ["__autheris_group_count"] = null },
                new Dictionary<string, object?> { ["region"] = "DBNULL_GROUP", ["mv_revenue"] = 88m, ["__autheris_group_count"] = DBNull.Value },
                new Dictionary<string, object?> { ["region"] = "MISSING_GROUP", ["mv_revenue"] = 77m }
            ],
            4, 1));

        var backend = new DatabricksMetricViewSemanticBackend(fakeSql);
        var metric = new DbtMetric("mv_total_revenue", "simple", null, null, null, null, ["region"], ["mv_revenue"], new Dictionary<string, string>());
        var plan = new SemanticQueryPlan(
            AnchorModel: mvModel,
            InvolvedModels: [mvModel],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase) { ["sales_mv"] = mvTable },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase)
            {
                ["mv_revenue"] = new(mvModel, mvModel.Measures[0])
            },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["region"] = "sales_mv" },
            GroupByDimensions: ["region"],
            TimeGranularity: null,
            Where: null,
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: 5,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(StringComparer.OrdinalIgnoreCase),
            HasMetricScopedConsent: false,
            ManifestVersion: "2.0");

        var result = await backend.ExecuteAsync(MakeCaller(), DefaultTenant, plan);

        result.Metadata.Suppressed.ShouldBeTrue();
        result.Groups.ShouldHaveSingleItem().GroupKey["region"].ShouldBe("EU");
    }

    // ------------------------------------------------------------------ Helpers & Hand-Rolled Fakes

    private static TableMetadata MakeTable(string domain, string schema, string tableName, (string Name, string Type)[] cols)
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, schema, tableName),
            Table = new Table
            {
                Id = id,
                SourceType = "SqlServer",
                SourceName = domain,
                SchemaName = schema,
                TableName = tableName,
                DataSourceType = DataSourceType.Sql,
                ObjectKind = DiscoveryObjectKind.Table,
                IsActive = true,
                NonPersonal = true
            },
            NonPersonal = true,
            Columns = cols.Select(c => new TableColumn { TableId = id, ColumnName = c.Name, DataType = c.Type }).ToList()
        };
    }

    private sealed class RecordingSqlService(Func<string, GovernedSqlResult> responder) : IGovernedSqlExecutionService
    {
        public List<string> CapturedSqls { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            CapturedSqls.Add(request.Sql);
            return Task.FromResult(responder(request.Sql));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class CapturingAggregationService : IGovernedAggregationService
    {
        public AggregationQuery? LastQuery { get; private set; }

        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default)
        {
            LastQuery = query;
            var groupKey = (query.GroupBy ?? []).ToDictionary(g => g, _ => (object?)"paid", StringComparer.OrdinalIgnoreCase);
            var aggs = (query.Aggregates ?? []).ToDictionary(a => a.EffectiveAlias, _ => (object?)0m, StringComparer.OrdinalIgnoreCase);
            return Task.FromResult(new AggregationResult(
                query.Table,
                [new AggregationGroupRow(groupKey, 1, aggs)],
                Totals: null,
                new AggregationMetadata(1, SmallGroupStrategy.Suppress, false, 0, 0, false, false)));
        }
    }

    private sealed class ThrowingAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            throw new InvalidOperationException("Unexpected single-model aggregation call.");
    }

    private sealed class FixedPdp(TableAccessDecision decision) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) => ValueTask.FromResult(decision);

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(_ => decision).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
