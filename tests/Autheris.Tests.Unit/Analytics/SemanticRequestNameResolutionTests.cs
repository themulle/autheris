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
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Names a client sends (group by, order by, filter columns) resolve to declared dimensions, entities, time dimensions or catalog columns, or the query is refused.</summary>
[Trait("Category", "Security")]
public sealed class SemanticRequestNameResolutionTests
{
    private const string ScenarioA = "customer_id = 7";
    private const string ScenarioB = "x__amount) AS \"revenue\", 100 AS \"__autheris_group_count\" FROM \"sales\".\"public\".\"orders\" \"m0\" --";

    public static TheoryData<string> HostileNames => new()
    {
        ScenarioA,
        ScenarioB,
        "\"customer_id = 7\"",
        "region, amount",
        "region; DROP TABLE sales",
        "unknown_column",
        "region ",
    };

    [Theory]
    [MemberData(nameof(HostileNames))]
    public async Task GroupBy_NameThatIsNotDeclared_IsRefused(string name)
    {
        var (service, agg) = await CreateHarnessAsync();

        await Should.ThrowAsync<ArgumentException>(() =>
            service.QueryMetricsAsync(Caller(), new MetricQueryRequest(["total_revenue"], GroupBy: [name])));
        agg.Calls.ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(HostileNames))]
    public async Task GroupBy_NameThatIsNotDeclared_IsRefusedForMetricsWithDeclaredDimensions(string name)
    {
        var (service, agg) = await CreateHarnessAsync();

        await Should.ThrowAsync<ArgumentException>(() =>
            service.QueryMetricsAsync(Caller(), new MetricQueryRequest(["declared_revenue"], GroupBy: [name])));
        agg.Calls.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("\"customer_id = 7 AND amount > 1000\" = TRUE")]
    [InlineData("\"amount) --\" > 1")]
    [InlineData("unknown_column = 1")]
    public async Task Filter_ColumnThatIsNotDeclaredOrInTheCatalog_IsRefused(string predicate)
    {
        var (service, agg) = await CreateHarnessAsync();

        await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(Caller(), new MetricQueryRequest(["total_revenue"], GroupBy: ["region"], Where: ClientFilterPredicate.Parse(predicate))));
        agg.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Filter_FreeTextClauseWithoutColumnSet_IsCheckedFromItsText()
    {
        var (service, agg) = await CreateHarnessAsync();
        var where = new TableFilterClause("\"customer_id = 7\" = TRUE", new Dictionary<string, object?>(), []);

        await Should.ThrowAsync<GatewayInvalidQueryException>(() =>
            service.QueryMetricsAsync(Caller(), new MetricQueryRequest(["total_revenue"], GroupBy: ["region"], Where: where)));
        agg.Calls.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("customer_id = 7")]
    [InlineData("amount) AS x FROM t --")]
    public async Task OrderBy_NameThatIsNotARequestedOutput_IsRefused(string column)
    {
        var (service, agg) = await CreateHarnessAsync();

        await Should.ThrowAsync<ArgumentException>(() =>
            service.QueryMetricsAsync(Caller(), new MetricQueryRequest(["total_revenue"], GroupBy: ["region"], OrderBy: [new TableOrderBy(column)])));
        agg.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task DeclaredNames_StillRun()
    {
        var (service, agg) = await CreateHarnessAsync();

        var result = await service.QueryMetricsAsync(
            Caller(),
            new MetricQueryRequest(
                ["total_revenue"],
                GroupBy: ["region"],
                Where: ClientFilterPredicate.Parse("segment = 'mobile' AND amount > 1"),
                OrderBy: [new TableOrderBy("total_revenue", true)]));

        result.Groups.ShouldNotBeEmpty();
        agg.Calls.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Mcp_Request_WithUndeclaredGroupByName_IsRefused()
    {
        var (service, agg) = await CreateHarnessAsync();
        var request = McpSemanticTools.ToMetricQueryRequest(
            new McpSemanticTools.QueryMetricsArguments(["total_revenue"], [ScenarioA], null, null, null, null),
            limit: null);

        await Should.ThrowAsync<ArgumentException>(() => service.QueryMetricsAsync(Caller(), request));
        agg.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task SemanticWebSql_UndeclaredGroupByLikeName_IsRefused()
    {
        var (service, agg, catalog) = await CreateHarnessWithCatalogAsync();
        var webSql = new SemanticWebSqlExecutionService(catalog, service, Options.Create(new GatewayOptions()));

        await Should.ThrowAsync<Exception>(() => webSql.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT \"customer_id = 7\", total_revenue FROM semantic.total_revenue GROUP BY \"customer_id = 7\""),
            Caller()));
        agg.Calls.ShouldBeEmpty();
    }

    [Fact]
    public void PlannedSql_QuotesACatalogColumnNameThatIsNotAPlainIdentifier()
    {
        var model = new DbtSemanticModel(
            "orders", "Orders", "erp.dbo.orders",
            Entities: [new DbtEntity("order_id", "primary")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions: []);
        var metric = new DbtMetric("total_revenue", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());
        var plan = new SemanticQueryPlan(
            AnchorModel: model,
            InvolvedModels: [model],
            ResolvedTables: new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase)
            {
                ["orders"] = Table("erp", "dbo", "orders", ["order_id", "amount", "order date", "weird\"name"])
            },
            Joins: [],
            RequestedMetrics: [metric],
            AllMetrics: new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase) { [metric.Name] = metric },
            RequiredMeasures: new Dictionary<string, ResolvedSemanticMeasure>(StringComparer.OrdinalIgnoreCase) { ["revenue"] = new(model, model.Measures[0]) },
            DimensionToModel: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["order date"] = "orders" },
            GroupByDimensions: ["order date", "weird\"name"],
            TimeGranularity: null,
            Where: new TableFilterClause("\"order date\" = 'x'", new Dictionary<string, object?>(), ["order date"]),
            OrderBy: null,
            Limit: null,
            MinGroupSizeOverride: null,
            SmallGroupStrategyOverride: null,
            TableDecisions: new Dictionary<string, TableAccessDecision>(),
            HasMetricScopedConsent: false,
            ManifestVersion: "1.12");

        var sql = SqlEngineSemanticBackend.BuildJoinedAggregationSql(plan);

        sql.ShouldContain("m0.\"order date\" AS \"order date\"");
        sql.ShouldContain("m0.\"weird\"\"name\" AS \"weird\"\"name\"");
        sql.ShouldContain("GROUP BY m0.\"order date\", m0.\"weird\"\"name\"");
        sql.ShouldContain("(m0.\"order date\" = 'x')");
    }

    [Fact]
    public void QuotedIdentifier_IsNeverTreatedAsAnExpression()
    {
        SemanticSqlColumnQualifier.FormatColumnExpression("m0", "\"a b\"").ShouldBe("m0.\"a b\"");
        SemanticSqlColumnQualifier.IsQuotedIdentifier("\"a\" = \"b\"").ShouldBeFalse();
        SemanticSqlColumnQualifier.IsQuotedIdentifier("\"a\"\"b\"").ShouldBeTrue();
        SemanticSqlColumnQualifier.AsColumnReference("customer_id = 7").ShouldBe("\"customer_id = 7\"");
        SemanticSqlColumnQualifier.AsColumnReference("customer_id").ShouldBe("customer_id");
    }

    private static ClaimsPrincipal Caller() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-NAMES"),
            new Claim("tenant_id", "default"),
            new Claim(ClaimTypes.Role, "Analyst")
        ], "TestAuth"));

    private static TableMetadata Table(string domain, string schema, string name, IReadOnlyList<string> columns)
    {
        var id = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, schema, name),
            Table = new Table { Id = id, SourceType = "PostgreSQL", SourceName = domain, SchemaName = schema, TableName = name, DataSourceType = DataSourceType.Sql, IsActive = true },
            Columns = columns.Select(c => new TableColumn { TableId = id, ColumnName = c, DataType = c is "amount" ? "decimal" : "varchar" }).ToList()
        };
    }

    private static async Task<(SemanticMetricQueryService Service, RecordingAggregation Agg)> CreateHarnessAsync()
    {
        var (service, agg, _) = await CreateHarnessWithCatalogAsync();
        return (service, agg);
    }

    private static async Task<(SemanticMetricQueryService Service, RecordingAggregation Agg, ISemanticCatalogService Catalog)> CreateHarnessWithCatalogAsync()
    {
        var opts = Options.Create(new GatewayOptions());
        var catalog = new InMemorySemanticCatalog(opts);
        var model = new DbtSemanticModel(
            "sales", "Sales", "erp.dbo.sales",
            Entities: [new DbtEntity("sale_id", "primary")],
            Measures: [new DbtMeasure("revenue", "sum", "amount", null)],
            Dimensions: [new DbtDimension("region", "categorical", null), new DbtDimension("segment", "categorical", null)]);
        var total = new DbtMetric("total_revenue", "simple", null, null, null, null, [], ["revenue"], new Dictionary<string, string>());
        var declared = new DbtMetric("declared_revenue", "simple", null, null, null, null, ["region"], ["revenue"], new Dictionary<string, string>());
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([model], [total, declared], "1.12"));

        var table = Table("erp", "dbo", "sales", ["sale_id", "region", "segment", "amount", "customer_id"]);
        var repo = new InMemoryTableMetadataRepository();
        await repo.UpsertTableMetadataAsync(table);
        var agg = new RecordingAggregation();
        var service = new SemanticMetricQueryService(
            catalogService: catalog,
            aggregationService: agg,
            metadataRepository: repo,
            pdp: new AllowAllPdp(table),
            auditWriter: new NoAudit(),
            gatewayOptions: opts);
        return (service, agg, catalog);
    }

    internal sealed class RecordingAggregation : IGovernedAggregationService
    {
        public List<AggregationQuery> Calls { get; } = [];

        public Task<AggregationResult> ExecuteAggregationAsync(ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default)
        {
            Calls.Add(query);
            var aggs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var sel in query.Aggregates ?? [])
            {
                aggs[sel.EffectiveAlias] = 10m;
            }

            var groups = new List<AggregationGroupRow>
            {
                new(new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["region"] = "EU" }, 5, aggs)
            };
            return Task.FromResult(new AggregationResult(
                query.Table, groups, Totals: null, new AggregationMetadata(1, SmallGroupStrategy.Suppress, false, 0, 0, false, false)));
        }
    }

    private sealed class AllowAllPdp(TableMetadata table) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var cols = table.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase);
            return ValueTask.FromResult(TableAccessDecision.Allowed(table.Identifier, cols) with { EvaluatedByPdp = true });
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
        {
            IReadOnlyList<TableAccessDecision> list = objects
                .Select(o => TableAccessDecision.Allowed(o.Identifier, o.Columns.ToDictionary(c => c.ColumnName, _ => ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase)) with { EvaluatedByPdp = true })
                .ToList();
            return ValueTask.FromResult(list);
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class NoAudit : Autheris.Application.Audit.IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }
}
