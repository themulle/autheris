namespace Autheris.Tests.Unit.OData;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Application.Analytics;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>Semantic metrics as read-only OData entity sets (#1597).</summary>
public sealed class ODataMetricEntitySetTests
{
    private const string Root = "https://gateway.example/odata/v4";
    private const string Tenant = "analytics";
    private static readonly TableIdentifier Orders = new(Tenant, "public", "orders");

    private static TableMetadata OrdersTable(TableIdentifier? id = null) => new()
    {
        Identifier = id ?? Orders,
        Table = new Table { SchemaName = (id ?? Orders).Schema, TableName = (id ?? Orders).TableName, IsActive = true },
        Columns =
        [
            new TableColumn { ColumnName = "order_id", DataType = "int" },
            new TableColumn { ColumnName = "status", DataType = "varchar" },
            new TableColumn { ColumnName = "secret", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" },
            new TableColumn { ColumnName = "ordered_at", DataType = "timestamp" }
        ],
        PrimaryKeyColumns = ["order_id"]
    };

    private static DbtSemanticManifest Manifest(string metricName = "revenue", string relation = "analytics.public.orders") => new(
        [
            new DbtSemanticModel(
                "orders", "Orders", relation,
                [new DbtEntity("order_id", "primary")],
                [new DbtMeasure("order_total", "sum", "amount", null), new DbtMeasure("order_count", "count", "order_id", null)],
                [
                    new DbtDimension("status", "categorical", "Order status"),
                    new DbtDimension("secret", "categorical", null),
                    new DbtDimension("ordered_at", "time", null, TimeGranularity: "day")
                ])
        ],
        [
            new DbtMetric(metricName, "simple", "Total revenue", "Revenue", null, null, [], ["order_total"], new Dictionary<string, string>()),
            new DbtMetric("orders_count", "simple", null, "Orders", null, null, ["status"], ["order_count"], new Dictionary<string, string>())
        ],
        "v1");

    private static ClaimsPrincipal Caller(string tenant = Tenant) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-4242"), new Claim("tenant_id", tenant)], "TestAuth"));

    private sealed class FakeMetricQueryService : ISemanticMetricQueryService
    {
        public List<MetricQueryRequest> Requests { get; } = [];

        public Func<MetricQueryRequest, MetricQueryResult>? Respond { get; set; }

        public Exception? Throw { get; set; }

        public Task<MetricQueryResult> QueryMetricsAsync(ClaimsPrincipal principal, MetricQueryRequest request, CancellationToken ct = default)
        {
            Requests.Add(request);
            if (Throw is not null)
            {
                throw Throw;
            }

            return Task.FromResult(Respond?.Invoke(request) ?? Result(request.Metrics[0], []));
        }
    }

    private static MetricQueryResult Result(string metric, IReadOnlyList<AggregationGroupRow> groups, bool truncated = false, bool suppressed = false) =>
        new(
            [metric],
            "v1",
            groups,
            Totals: null,
            new AggregationMetadata(5, SmallGroupStrategy.Suppress, suppressed, suppressed ? 1 : 0, 0, false, truncated),
            new Dictionary<string, MetricDefinitionSummary>());

    private static AggregationGroupRow Group(string status, object? value, string metric = "revenue") =>
        new(new Dictionary<string, object?> { ["status"] = status }, 10, new Dictionary<string, object?> { [metric] = value });

    private sealed record Fixture(ODataHandler Handler, FakeMetricQueryService Metrics, StubGatewayExecutionService Execution);

    private static async Task<Fixture> CreateAsync(
        Func<TableMetadata, TableAccessDecision>? decide = null,
        DbtSemanticManifest? manifest = null,
        string manifestTenant = Tenant,
        ChannelRowLimitOptions? limits = null,
        string tenant = Tenant,
        params TableMetadata[] extraTables)
    {
        var repo = new InMemoryTableMetadataRepository(OrdersTable(new TableIdentifier(tenant, "public", "orders")));
        foreach (var extra in extraTables)
        {
            repo.Add(extra);
        }

        var catalog = new InMemorySemanticCatalog(Options.Create(new GatewayOptions()));
        await catalog.RegisterManifestAsync(manifest ?? Manifest(), new TenantId(tenant == Tenant ? manifestTenant : tenant));
        var enforcer = new DelegatingODataQueryPolicyEnforcer((_, meta, _, _) => ValueTask.FromResult(
            decide?.Invoke(meta) ?? TableAccessDecision.Allowed(meta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)));
        var execution = new StubGatewayExecutionService
        {
            OnExecutePage = (_, _, _, _) => throw new InvalidOperationException("Metric sets never read table rows directly.")
        };
        var metrics = new FakeMetricQueryService();
        var handler = new ODataHandler(
            repo,
            execution,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ODataHandler>.Instance,
            new TestHostEnvironment(Environments.Production),
            new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions { SizeLimit = 10 * 1024 * 1024 }),
            StaticCatalogVersionProvider.Instance,
            new Autheris.Application.Tenancy.TenantResolver(() => new TenancyOptions(), null, Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Application.Tenancy.TenantResolver>.Instance),
            PermissiveDataSourceOptionsResolver.Instance,
            new Autheris.Application.DataSources.IngressTransportContext(),
            enforcer)
        {
            SemanticCatalog = catalog,
            MetricQueryService = metrics,
            SemanticTenancy = new SemanticTenancy(null),
            RowLimits = limits ?? new ChannelRowLimitOptions()
        };
        return new Fixture(handler, metrics, execution);
    }

    private static TableAccessDecision DenyColumn(TableMetadata meta, string column) =>
        TableAccessDecision.Allowed(
            meta.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { [column] = ColumnAccessLevel.Deny },
            hasUnconstrainedColumnAllow: true);

    private static Task<ODataQueryResult> QueryAsync(Fixture f, ODataMetricEntitySet set, int? top = null, string? select = null, string? filter = null, string? orderBy = null) =>
        f.Handler.ExecuteMetricEntitySetQueryAsync(Caller(), Root, set, new ODataMetricQueryOptions(top, select, filter, orderBy));

    private static async Task<ODataMetricEntitySet> ResolveAsync(Fixture f, string name = "metric__revenue") =>
        (await f.Handler.ResolveMetricEntitySetAsync(Caller(), name)).ShouldNotBeNull();

    [Fact]
    public async Task Metadata_VisibleMetric_IsListedWithDimensionsAndValue()
    {
        var f = await CreateAsync();

        var csdl = await f.Handler.GetMetadataCsdlAsync(Caller());

        csdl.ShouldContain("<EntitySet Name=\"metric__revenue\" EntityType=\"Autheris.OData.metric__revenue\" />");
        csdl.ShouldContain("<EntitySet Name=\"metric__orders_count\"");
        csdl.ShouldContain("<Property Name=\"status\" Type=\"Edm.String\" Nullable=\"false\">");
        csdl.ShouldContain("<Property Name=\"ordered_at\" Type=\"Edm.DateTimeOffset\" Nullable=\"false\" />");
        csdl.ShouldContain("<Property Name=\"revenue\" Type=\"Edm.Decimal\" Scale=\"variable\" />");
        csdl.ShouldContain("<Property Name=\"orders_count\" Type=\"Edm.Int64\" />");
        System.Xml.Linq.XDocument.Parse(csdl).ShouldNotBeNull();

        var doc = (Dictionary<string, object?>)await f.Handler.GetServiceDocumentAsync(Root, Caller());
        var names = ((List<object>)doc["value"]!).Cast<Dictionary<string, object?>>().Select(e => (string)e["name"]!).ToList();
        names.ShouldContain("metric__revenue");
        names.ShouldContain("analytics_public_orders");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_InvisibleMetric_IsAbsent()
    {
        // The caller is denied on the metric's base table: the metric is absent everywhere, like the table.
        var f = await CreateAsync(decide: meta => TableAccessDecision.Denied(meta.Identifier, "denied"));

        var csdl = await f.Handler.GetMetadataCsdlAsync(Caller());
        var doc = (Dictionary<string, object?>)await f.Handler.GetServiceDocumentAsync(Root, Caller());

        csdl.ShouldNotContain("metric__");
        ((List<object>)doc["value"]!).ShouldBeEmpty();
        (await f.Handler.ResolveMetricEntitySetAsync(Caller(), "metric__revenue")).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_MetricOfAnotherTenant_IsAbsent()
    {
        var f = await CreateAsync(manifestTenant: "finance");

        (await f.Handler.GetMetadataCsdlAsync(Caller())).ShouldNotContain("metric__");
        (await f.Handler.ResolveMetricEntitySetAsync(Caller(), "metric__revenue")).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_HiddenDimensionColumn_IsNotExposed()
    {
        var f = await CreateAsync(decide: meta => DenyColumn(meta, "secret"));

        var csdl = await f.Handler.GetMetadataCsdlAsync(Caller());
        var set = await ResolveAsync(f);

        csdl.ShouldContain("metric__revenue");
        csdl.ShouldNotContain("secret");
        set.FindDimension("secret").ShouldBeNull();
        set.FindDimension("status").ShouldNotBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_TableWithSameName_WinsOverMetric()
    {
        // Tenant "metric" owns a table whose entity name is "metric__x_revenue", the set name of its metric "x_revenue": the table keeps
        // the name and the metric set is left out (listing and resolution agree).
        const string tenant = "metric";
        var shadow = OrdersTable(new TableIdentifier(tenant, "_x", "revenue"));
        ODataEntityNames.BaseName(shadow.Identifier).ShouldBe("metric__x_revenue");
        var f = await CreateAsync(manifest: Manifest("x_revenue", $"{tenant}.public.orders"), tenant: tenant, extraTables: shadow);

        var csdl = await f.Handler.GetMetadataCsdlAsync(Caller(tenant));

        csdl.ShouldContain("<EntitySet Name=\"metric__x_revenue\" EntityType=\"Autheris.OData.metric__x_revenue\" />");
        csdl.ShouldContain("<EntitySet Name=\"metric__orders_count\"");
        System.Text.RegularExpressions.Regex.Count(csdl, "EntitySet Name=\"metric__x_revenue\"").ShouldBe(1);
        csdl.ShouldNotContain("<Property Name=\"x_revenue\"");
        (await f.Handler.ResolveMetricEntitySetAsync(Caller(tenant), "metric__x_revenue")).ShouldBeNull();
        (await f.Handler.ResolveEntitySetAsync(Caller(tenant), "metric__x_revenue")).ShouldBe(shadow.Identifier);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_ExpressionDimensionOverHiddenColumn_IsNotExposed()
    {
        var manifest = new DbtSemanticManifest(
            [
                new DbtSemanticModel(
                    "orders", "Orders", "analytics.public.orders",
                    [new DbtEntity("order_id", "primary")],
                    [new DbtMeasure("order_total", "sum", "amount", null)],
                    [
                        new DbtDimension("secret_band", "categorical", null, Expr: "CASE WHEN secret = 'vip' THEN 'a' ELSE 'b' END"),
                        new DbtDimension("status_upper", "categorical", null, Expr: "UPPER(status)"),
                        new DbtDimension("ghost", "categorical", null)
                    ])
            ],
            [new DbtMetric("revenue", "simple", null, "Revenue", null, null, [], ["order_total"], new Dictionary<string, string>())],
            "v1");
        var f = await CreateAsync(decide: meta => DenyColumn(meta, "secret"), manifest: manifest);

        var csdl = await f.Handler.GetMetadataCsdlAsync(Caller());
        var set = await ResolveAsync(f);

        set.FindDimension("secret_band").ShouldBeNull();
        set.FindDimension("ghost").ShouldBeNull();
        set.FindDimension("status_upper").ShouldNotBeNull();
        csdl.ShouldNotContain("secret_band");
        csdl.ShouldNotContain("ghost");
        (await QueryAsync(f, set, filter: "secret_band eq 'a'")).StatusCode.ShouldBe(400);
        f.Metrics.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Metadata_MetricFilterJoiningHiddenTable_IsAbsent()
    {
        var customers = new TableIdentifier(Tenant, "public", "customers");
        var customersTable = new TableMetadata
        {
            Identifier = customers,
            Table = new Table { SchemaName = "public", TableName = "customers", IsActive = true },
            Columns = [new TableColumn { ColumnName = "customer_id", DataType = "int" }, new TableColumn { ColumnName = "region", DataType = "varchar" }],
            PrimaryKeyColumns = ["customer_id"]
        };
        var manifest = new DbtSemanticManifest(
            [
                new DbtSemanticModel(
                    "orders", "Orders", "analytics.public.orders",
                    [new DbtEntity("order_id", "primary"), new DbtEntity("customer", "foreign", Expr: "order_id")],
                    [new DbtMeasure("order_total", "sum", "amount", null)],
                    [new DbtDimension("status", "categorical", null)]),
                new DbtSemanticModel(
                    "customers", "Customers", "analytics.public.customers",
                    [new DbtEntity("customer", "primary", Expr: "customer_id")],
                    [],
                    [new DbtDimension("region", "categorical", null)])
            ],
            [
                new DbtMetric("eu_revenue", "simple", null, "EU revenue", "{{ Dimension('customer__region') }} = 'EU'", null, [], ["order_total"], new Dictionary<string, string>()),
                new DbtMetric("revenue", "simple", null, "Revenue", null, null, [], ["order_total"], new Dictionary<string, string>())
            ],
            "v1");

        var hidden = await CreateAsync(
            decide: meta => meta.Identifier == customers
                ? TableAccessDecision.Denied(meta.Identifier, "denied")
                : TableAccessDecision.Allowed(meta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            manifest: manifest,
            extraTables: customersTable);
        var visible = await CreateAsync(manifest: manifest, extraTables: customersTable);

        var csdl = await hidden.Handler.GetMetadataCsdlAsync(Caller());
        csdl.ShouldContain("metric__revenue");
        csdl.ShouldNotContain("metric__eu_revenue");
        (await hidden.Handler.ResolveMetricEntitySetAsync(Caller(), "metric__eu_revenue")).ShouldBeNull();
        (await visible.Handler.ResolveMetricEntitySetAsync(Caller(), "metric__eu_revenue")).ShouldNotBeNull();
    }

    [Fact]
    public async Task Query_SelectFilterOrderBy_MapToTheGovernedMetricRequest()
    {
        var f = await CreateAsync();
        f.Metrics.Respond = r => Result("revenue", [Group("open", 12.5m), Group("paid", 99m)]);
        var set = await ResolveAsync(f);

        var result = await QueryAsync(f, set, top: 10, select: "status,revenue", filter: "status ne 'void'", orderBy: "revenue desc");

        result.StatusCode.ShouldBe(200);
        var request = f.Metrics.Requests.ShouldHaveSingleItem();
        request.Metrics.ShouldBe(["revenue"]);
        request.GroupBy.ShouldBe(["status"]);
        request.Where.ShouldNotBeNull();
        request.OrderBy.ShouldHaveSingleItem().ShouldBe(new TableOrderBy("revenue", true));
        request.Limit.ShouldBe(10);
        var payload = (Dictionary<string, object?>)result.Payload;
        payload["@odata.context"].ShouldBe($"{Root}/$metadata#metric__revenue");
        var rows = (List<IReadOnlyDictionary<string, object?>>)payload["value"]!;
        rows.Count.ShouldBe(2);
        rows[0]["status"].ShouldBe("open");
        rows[0]["revenue"].ShouldBe(12.5m);
        rows[0].ContainsKey("ordered_at").ShouldBeFalse();
        f.Execution.PageCalls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Query_WithoutSelect_GroupsByEveryDeclaredDimension()
    {
        var f = await CreateAsync();
        var set = await ResolveAsync(f);

        (await QueryAsync(f, set)).StatusCode.ShouldBe(200);

        f.Metrics.Requests.ShouldHaveSingleItem().GroupBy.ShouldBe(["status", "secret", "ordered_at"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Query_InvisibleMetric_AnswersLikeUnknownTable()
    {
        var f = await CreateAsync(decide: meta => TableAccessDecision.Denied(meta.Identifier, "denied"));

        var hidden = await FlatAsync(f.Handler, "metric__revenue");
        var unknownMetric = await FlatAsync(f.Handler, "metric__does_not_exist");
        var unknownTable = await FlatAsync(f.Handler, "no_such_table");

        hidden.Status.ShouldBe(403);
        hidden.Body.ShouldContain("ACCESS_DENIED");
        hidden.Body.ShouldNotContain("revenue");
        hidden.ShouldBe(unknownTable);
        unknownMetric.ShouldBe(unknownTable);
        f.Metrics.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Query_DeniedByService_ReturnsFixedAccessDenied()
    {
        var f = await CreateAsync();
        f.Metrics.Throw = new GatewayForbiddenException("Access denied to analytics.public.orders for metric revenue.");
        var set = await ResolveAsync(f);

        var result = await QueryAsync(f, set);

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("ACCESS_DENIED");
        result.ErrorMessage!.ShouldNotContain("orders");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Query_StepUpRequired_Returns403WithTicket()
    {
        var f = await CreateAsync();
        f.Metrics.Throw = new HitLStepUpRequiredException("ticket-42", Orders);
        var set = await ResolveAsync(f);

        var result = await QueryAsync(f, set);

        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe(HitLStepUpRequiredException.Code);
        System.Text.Json.JsonSerializer.Serialize(result.Payload).ShouldContain("ticket-42");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Query_KAnonymity_IsEnforcedByService()
    {
        // The only data path is the governed metric query: the groups it suppressed never appear, and no table read happens.
        var f = await CreateAsync();
        f.Metrics.Respond = r => Result("revenue", [Group("paid", 99m)], suppressed: true);
        var set = await ResolveAsync(f);

        var result = await QueryAsync(f, set, select: "status");

        var rows = (List<IReadOnlyDictionary<string, object?>>)((Dictionary<string, object?>)result.Payload)["value"]!;
        rows.ShouldHaveSingleItem()["status"].ShouldBe("paid");
        f.Metrics.Requests.ShouldHaveSingleItem().SmallGroupStrategyOverride.ShouldBeNull();
        f.Execution.PageCalls.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Query_TopAboveCap_IsClamped()
    {
        var f = await CreateAsync(limits: new ChannelRowLimitOptions { MaxAllowedRows = 2, DefaultMaxRows = 1 });
        f.Metrics.Respond = r => Result("revenue", [Group("a", 1m), Group("b", 2m)], truncated: true);
        var set = await ResolveAsync(f);

        var capped = await QueryAsync(f, set, top: 1000, select: "status");
        var defaulted = await QueryAsync(f, set, select: "status");

        f.Metrics.Requests[0].Limit.ShouldBe(2);
        f.Metrics.Requests[1].Limit.ShouldBe(1);
        capped.Truncated.ShouldBeTrue();
        ((List<IReadOnlyDictionary<string, object?>>)((Dictionary<string, object?>)defaulted.Payload)["value"]!).Count.ShouldBe(1);
        defaulted.Truncated.ShouldBeTrue();
    }

    [Theory]
    [InlineData("revenue gt 5")]
    [InlineData("secret eq 'x'")]
    [InlineData("amount gt 5")]
    [Trait("Category", "Security")]
    public async Task Query_FilterOnHiddenOrMetricProperty_IsRejected(string filter)
    {
        var f = await CreateAsync(decide: meta => DenyColumn(meta, "secret"));
        var set = await ResolveAsync(f);

        var result = await QueryAsync(f, set, filter: filter);

        result.StatusCode.ShouldBe(400);
        result.ErrorMessage!.ShouldNotContain("secret");
        f.Metrics.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("$select=secret")]
    [InlineData("$orderby=amount")]
    [InlineData("$skip=10")]
    [InlineData("$count=true")]
    [InlineData("$expand=x")]
    [InlineData("$format=parquet")]
    [InlineData("$inlinecount=allpages")]
    [InlineData("$apply=groupby((status))")]
    [InlineData("$skiptoken=abc")]
    [Trait("Category", "Security")]
    public async Task Query_UnsupportedOrUnknownOption_IsRejectedNotIgnored(string query)
    {
        var f = await CreateAsync(decide: meta => DenyColumn(meta, "secret"));

        var response = await FlatAsync(f.Handler, "metric__revenue", "?" + query);

        response.Status.ShouldBeOneOf(400, 501);
        f.Metrics.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Flat_Route_ExecutesMetricSet_AndSignalsTruncation()
    {
        var f = await CreateAsync(limits: new ChannelRowLimitOptions { MaxAllowedRows = 1 });
        f.Metrics.Respond = r => Result("revenue", [Group("a", 1m), Group("b", 2m)], truncated: true);

        var response = await FlatAsync(f.Handler, "metric__revenue", "?$top=5&$select=status,revenue");

        response.Status.ShouldBe(200);
        response.Truncated.ShouldBe("true");
        response.Body.ShouldContain("\"@odata.context\":\"http://localhost:8080/odata/v4/$metadata#metric__revenue\"");
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    [Trait("Category", "Security")]
    public async Task Write_OnMetricSet_Returns405(string method)
    {
        var reached = false;
        var middleware = new SecurityHeadersMiddleware(_ => { reached = true; return Task.CompletedTask; }, new GatewayOptions(), new TestHostEnvironment(Environments.Production));
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Path = "/odata/v4/metric__revenue";
        context.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(context);

        context.Response.StatusCode.ShouldBe(405);
        reached.ShouldBeFalse();
    }

    [Theory]
    [InlineData("revenue", "metric__revenue")]
    [InlineData("bad-name", null)]
    [InlineData("1st", null)]
    [InlineData("umlaut_ä", null)]
    public void EntitySetName_RequiresSimpleIdentifier(string metric, string? expected)
    {
        ODataMetricEntitySets.EntitySetNameOf(metric).ShouldBe(expected);
    }

    private sealed record FlatResponse(int Status, string Body, string? Truncated);

    private static async Task<FlatResponse> FlatAsync(ODataHandler handler, string entitySetName, string query = "")
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("localhost", 8080);
        context.Request.Path = "/odata/v4/" + entitySetName;
        context.Request.QueryString = new QueryString(query);
        context.Response.Body = new MemoryStream();
        context.User = Caller();
        var services = new ServiceCollection();
        services.AddSingleton<IHostEnvironment>(new TestHostEnvironment(Environments.Production));
        services.AddLogging();
        context.RequestServices = services.BuildServiceProvider();

        var result = await ODataEndpoints.HandleFlatEntitySetRequestAsync(entitySetName, handler, context);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var body = await new StreamReader(context.Response.Body).ReadToEndAsync();
        var truncated = context.Response.Headers.TryGetValue("X-Autheris-Truncated", out var t) ? t.ToString() : null;
        return new FlatResponse(context.Response.StatusCode, body, truncated);
    }
}
