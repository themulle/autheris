namespace Autheris.Tests.Unit.Analytics;

using Autheris.Application.Policy.Pdp;
using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Dbt;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#112 P2 WP-4 (T-4.1..T-4.5, SEC-112-16 d, SEC-112-18, A1-3, A1-6): typed-where and kinds of the metric service.</summary>
public sealed class SemanticMetricQueryServiceP2Tests
{
    private sealed class Rig
    {
        public required SemanticMetricQueryService Service { get; init; }
        public required ISemanticCatalogService Catalog { get; init; }
        public required IGovernedAggregationService Aggregation { get; init; }
        public required IAuditWriter Audit { get; init; }
        public AggregationQuery? Captured { get; set; }
    }

    private static ClaimsPrincipal Principal(bool sid = true, string role = "Analyst")
    {
        var claims = new List<Claim> { new(ClaimTypes.Name, "u"), new(ClaimTypes.Role, role) };
        if (sid) claims.Add(new Claim(ClaimTypes.PrimarySid, "S-1-5-21-U1"));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static DbtMetric Metric(string name, string? filter = null, string measure = "order_total") =>
        new(name, "simple", "d", name, filter, "{ \"measure\": \"x\" }", ["status"], [measure],
            new Dictionary<string, string> { ["model"] = "orders" }, Unit: "EUR");

    private static async Task<Rig> NewRigAsync(
        IEnumerable<DbtMetric>? metrics = null,
        bool allow = true,
        IEnumerable<DbtMeasure>? measures = null,
        ISemanticCatalogService? catalogOverride = null)
    {
        var options = SemanticCatalogTestKit.Mode();
        var catalog = catalogOverride ?? new InMemorySemanticCatalog(options);
        var model = new DbtSemanticModel(
            "orders", "d", "analytics.public.orders", [new DbtEntity("id", "primary")],
            (measures ?? [new DbtMeasure("order_total", "sum", "amount", null), new DbtMeasure("order_count", "count", "1", null)]).ToList(),
            [new DbtDimension("status", "categorical", null)]);
        if (catalogOverride is null)
        {
            await catalog.RegisterManifestAsync(new DbtSemanticManifest([model], (metrics ?? [Metric("revenue")]).ToList(), "tv-1"));
        }

        var table = SemanticManifestValidatorTests.Orders();
        var repo = Substitute.For<ITableMetadataRepository>();
        repo.GetTableMetadataAsync(table.Identifier, Arg.Any<CancellationToken>()).Returns(table);
        repo.StubAllTables([table]);

        var pdp = Substitute.For<IAccessDecisionPoint>();
        var decision = allow
            ? TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear, ["status"] = ColumnAccessLevel.Clear, ["amount"] = ColumnAccessLevel.Clear
            })
            : TableAccessDecision.Denied(table.Identifier, "no consent");
        pdp.DecideAsync(Arg.Any<AccessRequest>(), Arg.Any<CancellationToken>())
            .Returns(decision);

        var aggregation = Substitute.For<IGovernedAggregationService>();
        var audit = Substitute.For<IAuditWriter>();
        var rig = new Rig
        {
            Audit = audit,
            Service = new SemanticMetricQueryService(
                catalog, aggregation, repo, consentRepository: null, pdp: pdp,
                auditWriter: audit, gatewayOptions: options),
            Catalog = catalog,
            Aggregation = aggregation
        };
        aggregation.ExecuteAggregationAsync(Arg.Any<ClaimsPrincipal>(), Arg.Do<AggregationQuery>(q => rig.Captured = q), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var q = ci.Arg<AggregationQuery>();
                var aggs = q.Aggregates!.ToDictionary(a => a.EffectiveAlias, _ => (object?)1m, StringComparer.OrdinalIgnoreCase);
                var keys = (q.GroupBy ?? []).ToDictionary(g => g, _ => (object?)"x", StringComparer.OrdinalIgnoreCase);
                return new AggregationResult(
                    q.Table, [WithColumnMaps(new AggregationGroupRow(keys, 5, aggs))], WithColumnMaps(new AggregationGroupRow(new Dictionary<string, object?>(), 5, aggs)),
                    new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false));
            });
        return rig;
    }

    /// <summary>The table aggregation also fills a value per physical column.</summary>
    private static AggregationGroupRow WithColumnMaps(AggregationGroupRow row)
    {
        var byColumn = new Dictionary<string, object?> { ["amount"] = 1m };
        return row with { Sum = byColumn, Avg = byColumn, Min = byColumn, Max = byColumn };
    }

    /// <summary>The answer of every channel is the result of the service, so the service returns the requested metrics and nothing they are computed from.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_result_holds_only_the_requested_metrics(bool ordered)
    {
        var ratio = new DbtMetric("avg_value", "ratio", null, null, null, null, ["status"], ["order_total", "order_count"], new Dictionary<string, string> { ["model"] = "orders" });
        var rig = await NewRigAsync([Metric("order_total"), ratio]);

        var result = await rig.Service.QueryMetricsAsync(
            Principal(), new MetricQueryRequest(["avg_value"], GroupBy: ["status"], OrderBy: ordered ? [new TableOrderBy("avg_value")] : null));

        rig.Captured!.Aggregates!.Select(a => a.EffectiveAlias).ShouldBe(["order_total", "order_count"], ignoreOrder: true);
        foreach (var row in result.Groups.Append(result.Totals!))
        {
            row.Aggregates.Keys.ShouldBe(["avg_value"]);
            new[] { row.Sum, row.Avg, row.Min, row.Max }.ShouldAllBe(map => map.Count == 0);
        }

        result.Groups.Single().Group.Keys.ShouldBe(["status"]);
        result.Groups.Single().Count.ShouldBe(5);
        System.Text.Json.JsonSerializer.Serialize(result).ShouldNotContain("order_total");
    }

    /// <summary>What does not fit in a request about a metric is told only to a caller who may read it; for others the metric does not exist.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task The_shape_of_a_request_is_judged_only_for_a_caller_who_may_read_the_metric()
    {
        MetricQueryRequest[] misshapen =
        [
            new(["revenue"], GroupBy: ["zzz"]),
            new(["revenue"], GroupBy: ["status__fortnight"]),
            new(["revenue"], GroupBy: ["metric_time__month"], TimeGranularity: "fortnight")
        ];
        foreach (var request in misshapen)
        {
            var granted = await NewRigAsync();
            var denied = await NewRigAsync(allow: false);

            var refused = await Should.ThrowAsync<Exception>(() => granted.Service.QueryMetricsAsync(Principal(), request));
            refused.ShouldNotBeOfType<GatewayForbiddenException>();
            (await Should.ThrowAsync<GatewayForbiddenException>(() => denied.Service.QueryMetricsAsync(Principal(), request))).Message.ShouldBe("Access denied.");
            denied.Audit.ReceivedCalls().Count().ShouldBe(1, "a denial is recorded whatever the shape of the request");
            granted.Audit.ReceivedCalls().ShouldBeEmpty();
            (await Should.ThrowAsync<GatewayForbiddenException>(() => denied.Service.EvaluateAccessAsync(Principal(), request))).Message.ShouldBe("Access denied.");
        }
    }

    [Fact]
    public async Task T_4_2_TypedWhere_BuildsAClauseWithBoundParameters_AndKeepsTheMetricFilter()
    {
        var rig = await NewRigAsync([Metric("revenue", filter: "amount > 5")]);
        var typed = new TreeComparison("STATUS", TreeFilterOperator.Eq, "completed") { DeclaredKind = ColumnValueKind.String };

        var result = await rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"]) { TypedWhere = typed });

        var where = rig.Captured!.Where!;
        where.SqlPredicate.ShouldContain("amount > 5");
        where.SqlPredicate.ShouldContain(TreeFilterClauseBuilder.ParameterPrefix);
        where.SqlPredicate.ShouldNotContain("completed");
        where.Parameters.Values.ShouldContain("completed");
        where.ReferencedColumns.ShouldContain("status");
        where.ReferencedColumns.ShouldContain("amount");
        result.ManifestVersion.ShouldBe("tv-1");
    }

    [Fact]
    public async Task T_4_2_TypedWhere_AndTextWhere_AreMutuallyExclusive()
    {
        var rig = await NewRigAsync();

        await Should.ThrowAsync<ArgumentException>(() => rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(
            ["revenue"], Where: new TableFilterClause("status = 'x'", new Dictionary<string, object?>(), ["status"]))
        { TypedWhere = new TreeComparison("status", TreeFilterOperator.Eq, "x") }));
        rig.Captured.ShouldBeNull();
    }

    [Fact]
    public async Task T_4_3_StringFilterOnIntColumn_IsMetricFilterInvalid_BeforeTheEngine()
    {
        var rig = await NewRigAsync();
        var typed = new TreeComparison("id", TreeFilterOperator.Eq, "5") { DeclaredKind = ColumnValueKind.String };

        var ex = await Should.ThrowAsync<MetricFilterInvalidException>(() =>
            rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"]) { TypedWhere = typed }));

        ex.ErrorCode.ShouldBe("METRIC_FILTER_INVALID");
        ex.Message.ShouldNotContain("id");
        ex.Message.ShouldNotContain("5");
        rig.Captured.ShouldBeNull();
    }

    [Fact]
    public async Task T_4_3_UnknownDimension_IsColumnUnavailable()
    {
        var rig = await NewRigAsync();
        var typed = new TreeComparison("no_such_column", TreeFilterOperator.Eq, "x") { DeclaredKind = ColumnValueKind.String };

        await Should.ThrowAsync<AggregationColumnUnavailableException>(() =>
            rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"]) { TypedWhere = typed }));
        rig.Captured.ShouldBeNull();
    }

    [Fact]
    public async Task T_4_4_ValueKinds_CoverSimpleRatioDerivedAndCountMetrics()
    {
        var ratio = new DbtMetric("avg_value", "ratio", null, null, null, null, ["status"], ["order_total", "order_count"], new Dictionary<string, string> { ["model"] = "orders" });
        var derived = new DbtMetric("net", "derived", null, null, null, "order_total - order_count", ["status"], [], new Dictionary<string, string> { ["model"] = "orders" });
        var rig = await NewRigAsync([Metric("revenue"), Metric("orders", measure: "order_count"), ratio, derived]);

        var result = await rig.Service.QueryMetricsAsync(
            Principal(), new MetricQueryRequest(["revenue", "orders", "avg_value", "net"], GroupBy: ["status"]));

        result.MetricValueKinds["revenue"].ShouldBe(AggregateValueKind.Decimal);
        result.MetricValueKinds["orders"].ShouldBe(AggregateValueKind.Int);
        result.MetricValueKinds["avg_value"].ShouldBe(AggregateValueKind.Decimal);
        result.MetricValueKinds["net"].ShouldBe(AggregateValueKind.Decimal);
        result.DimensionValueKinds["status"].ShouldBe(AggregateValueKind.String);
    }

    [Fact]
    public async Task T_4_4_SumOverIntColumn_IsInt_AndMinOverStringIsString()
    {
        var rig = await NewRigAsync(
            [Metric("max_status", measure: "max_status_m"), Metric("sum_ids", measure: "id_sum")],
            measures: [new DbtMeasure("max_status_m", "max", "status", null), new DbtMeasure("id_sum", "sum", "id", null)]);

        var result = await rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["max_status", "sum_ids"]));

        result.MetricValueKinds["max_status"].ShouldBe(AggregateValueKind.String);
        result.MetricValueKinds["sum_ids"].ShouldBe(AggregateValueKind.Int);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task T_4_5_UnknownMetric_NoConsent_AndClaimlessCaller_AreUniform()
    {
        var granted = await NewRigAsync();
        var denied = await NewRigAsync(allow: false);

        await Should.ThrowAsync<KeyNotFoundException>(() => granted.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["nope"])));
        var noConsent = await Should.ThrowAsync<GatewayForbiddenException>(() => denied.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"])));

        noConsent.Message.ShouldBe("Access denied.");
        granted.Captured.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_NoSid_Multi_NoAccess_ForTheMetricService()
    {
        var rig = await NewRigAsync();

        await Should.ThrowAsync<GatewayUnauthorizedException>(() => rig.Service.QueryMetricsAsync(Principal(sid: false), new MetricQueryRequest(["revenue"])));
        rig.Captured.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetricDefinitionSummary_AllowListOnly_NoFilterTypeParamsMeta()
    {
        var rig = await NewRigAsync([Metric("revenue", filter: "status = 'secret_filter'")]);

        var result = await rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"]));

        var json = JsonSerializer.Serialize(result.MetricDefinitions);
        json.ShouldContain("revenue");
        json.ShouldContain("EUR");
        json.ShouldNotContain("secret_filter");
        json.ShouldNotContain("measure");
        json.ShouldNotContain("model");
        json.ShouldNotContain("filter", Case.Insensitive);
        typeof(MetricDefinitionSummary).GetProperties().Select(p => p.Name)
            .ShouldBe(["Name", "Type", "Label", "Description", "Unit"], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StoredTemplate_ColumnRemovedAfterImport_FailsClosedAtQueryTime()
    {
        // The manifest was valid when imported; the base table no longer has the column the template references.
        var rig = await NewRigAsync([Metric("revenue", filter: "removed_column = 'x'")]);

        await Should.ThrowAsync<AggregationColumnUnavailableException>(() =>
            rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"])));
        rig.Captured.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StoredTemplate_DisallowedFunction_FailsClosedAtQueryTime()
    {
        var rig = await NewRigAsync([Metric("revenue", filter: "xp_cmdshell(status) = 'x'")]);

        await Should.ThrowAsync<AggregationColumnUnavailableException>(() =>
            rig.Service.QueryMetricsAsync(Principal(), new MetricQueryRequest(["revenue"])));
    }
}
