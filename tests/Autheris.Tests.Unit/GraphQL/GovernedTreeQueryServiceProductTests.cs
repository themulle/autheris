using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// Data product root fields of a GraphQL tree run through the governed SQL path (planned table read, Rest transport) after the
/// channel's own decision, audit and step-up; they never reach the connection factory.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernedTreeQueryServiceProductTests
{
    private static readonly TableIdentifier Orders = new("products", "t_abc", "sales__orders");
    private static readonly TableIdentifier Items = new("products", "t_abc", "sales__items");
    private static readonly TableIdentifier Plain = new("blog", "main", "authors");

    private static TableMetadata Meta(TableIdentifier id, string sourceName, bool active = true) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = sourceName, SchemaName = id.Schema, TableName = id.TableName, SourceType = "PostgreSql", IsActive = active },
        PrimaryKeyColumns = ["id"],
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "name", DataType = "text" }
        ]
    };

    private static ResolvedTableAccess Allowed(TableMetadata metadata) => new(
        metadata,
        TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
        new TenantId("t1"),
        new Sid("S-1-5-21-DAVID"),
        DefaultTenantCaller.Principal());

    private sealed class CountingGate : ITableReadConcurrencyGate
    {
        public int Acquired;
        public int Released;

        public IDisposable? TryEnter(string key, int maxConcurrent)
        {
            Interlocked.Increment(ref Acquired);
            return new Lease(this);
        }

        private sealed class Lease(CountingGate gate) : IDisposable
        {
            public void Dispose() => Interlocked.Increment(ref gate.Released);
        }
    }

    private sealed class FakeResolver(Dictionary<TableIdentifier, ResolvedTableAccess> access) : ITableAccessResolver
    {
        public List<TableIdentifier> Calls { get; } = [];

        public Task<ResolvedTableAccess> ResolveTableAccessAsync(
            ClaimsPrincipal? principal, TableIdentifier table, IReadOnlyList<string>? requestedFields,
            IReadOnlyDictionary<string, string[]>? requestHeaders, CancellationToken ct = default)
        {
            Calls.Add(table);
            return Task.FromResult(access[table]);
        }
    }

    private sealed class FakeFactory : ISqlConnectionFactory
    {
        public int Opened;

        public Task<System.Data.Common.DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            Interlocked.Increment(ref Opened);
            return Task.FromResult<System.Data.Common.DbConnection>(new StubJsonDbConnection("[]"));
        }
    }

    private sealed class FakeSql(Func<GovernedSqlQueryRequest, GovernedSqlResult> respond) : IGovernedSqlExecutionService
    {
        public List<GovernedSqlQueryRequest> Requests { get; } = [];

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakePlanner(DefaultOrderingKind ordering) : IGovernedTableReadPlanner
    {
        public List<TableReadIntent> Intents { get; } = [];
        public int CountCalls;

        public int Calls => Intents.Count + CountCalls;

        public PlannedTableRead Plan(TableReadIntent intent, TableMetadata metadata, TableAccessDecision decision)
        {
            Intents.Add(intent);
            return new PlannedTableRead("SELECT planned", new Dictionary<string, object?> { ["p0"] = 1 }, ["id", "name"], ordering);
        }

        public PlannedTableRead PlanCount(TableReadIntent intent, TableMetadata metadata, TableAccessDecision decision)
        {
            CountCalls++;
            return new PlannedTableRead("SELECT planned count", new Dictionary<string, object?>(), [GovernedTableReadPlanner.CountColumnAlias]);
        }

        public PlannedTableAggregate PlanAggregate(TableAggregateIntent intent, TableMetadata metadata, TableAccessDecision decision) => throw new NotSupportedException();

        public string BuildFullTableSelect(TableIdentifier table) => throw new NotSupportedException();

        public PlannedTableRead PlanKeysetStream(BulkTableStreamRequest request, TableMetadata metadata, TableAccessDecision decision, string? tenantId = null, string? callerSid = null) =>
            throw new NotSupportedException();
    }

    private sealed class Fixture
    {
        public required GovernedTreeQueryService Service { get; init; }
        public required FakeResolver Resolver { get; init; }
        public required InMemoryAuditLogRepository Audit { get; init; }
        public required FakeFactory Factory { get; init; }
        public required FakeSql Sql { get; init; }
        public required FakePlanner Planner { get; init; }
        public required IHitLStepUpEnforcer Enforcer { get; init; }
        public List<GovernedSqlQueryRequest> Requests => Sql.Requests;
        public List<TableReadIntent> Intents => Planner.Intents;

        public Task<JsonDocument> ExecuteAsync(ClaimsPrincipal? principal, TreeQueryNode root, string? opId = null, IReadOnlyDictionary<string, string[]>? headers = null) =>
            Service.ExecuteAsync(principal, root, headers, opId ?? Guid.NewGuid().ToString("N"));
    }

    private static Fixture Create(
        Action<Dictionary<TableIdentifier, ResolvedTableAccess>>? configure = null,
        bool withSql = true,
        bool withPlanner = true,
        DefaultOrderingKind ordering = DefaultOrderingKind.PrimaryKey,
        ITableReadConcurrencyGate? gate = null,
        Func<GovernedSqlQueryRequest, GovernedSqlResult>? sqlResult = null,
        IGovernedTableReadPlanner? realPlanner = null)
    {
        var access = new Dictionary<TableIdentifier, ResolvedTableAccess>
        {
            [Orders] = Allowed(Meta(Orders, "products")),
            [Items] = Allowed(Meta(Items, "products")),
            [Plain] = Allowed(Meta(Plain, "blog"))
        };
        configure?.Invoke(access);

        var resolver = new FakeResolver(access);
        var factory = new FakeFactory();
        var sql = new FakeSql(sqlResult ?? (_ => Rows(new Dictionary<string, object?> { ["id"] = 1, ["name"] = "a" })));
        var planner = new FakePlanner(ordering);
        var enforcer = Substitute.For<IHitLStepUpEnforcer>();
        var audit = new InMemoryAuditLogRepository();
        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                MaxConcurrentReadsPerUserAndTable = gate is null ? 0 : 1,
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["blog"] = new() { Provider = "PostgreSql", ConnectionString = "Host=stub;Database=test;" }
                }
            }
        };

        var service = new GovernedTreeQueryService(
            resolver, factory, audit, StubColumnMaskingProvider.Null, Options.Create(options), gate,
            hitlStepUpEnforcer: enforcer,
            governedSqlExecution: withSql ? sql : null,
            readPlanner: withPlanner ? realPlanner ?? planner : null);
        return new Fixture { Service = service, Resolver = resolver, Audit = audit, Factory = factory, Sql = sql, Planner = planner, Enforcer = enforcer };
    }

    private static GovernedSqlResult Rows(params IReadOnlyDictionary<string, object?>[] rows) =>
        new("SELECT planned", [], rows, rows.Length, 1);

    private static TreeQueryNode ProductRoot() => new(Orders, ["id", "name"]) { OrderBy = [new TreeOrder("id")] };

    private static ClaimsPrincipal Caller() => DefaultTenantCaller.Principal();

    [Fact]
    public async Task Product_root_reads_through_governed_sql_with_rest_transport_and_planned_read()
    {
        var f = Create();

        using var doc = await f.ExecuteAsync(Caller(), ProductRoot());

        var request = f.Requests.Single();
        request.Sql.ShouldBe("SELECT planned");
        request.Transport.ShouldBe(SqlTransports.Rest);
        request.PlannedTableRead.ShouldBeTrue();
        request.Parameters!["p0"].ShouldBe(1);
        doc.RootElement.GetArrayLength().ShouldBe(1);
        doc.RootElement[0].GetProperty("name").GetString().ShouldBe("a");
    }

    [Fact]
    public async Task Product_root_never_touches_connection_factory()
    {
        var f = Create();

        using var doc = await f.ExecuteAsync(Caller(), ProductRoot());

        f.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task Product_root_filter_order_limit_offset_are_planned_as_parameters()
    {
        var f = Create();
        var root = new TreeQueryNode(Orders, ["id", "NAME"])
        {
            Where = new TreeComparison("name", TreeFilterOperator.Eq, "x' OR '1'='1"),
            OrderBy = [new TreeOrder("NAME", true)],
            Limit = 7,
            Offset = 3
        };

        using var doc = await f.ExecuteAsync(Caller(), root);

        var intent = f.Intents.Single();
        intent.Limit.ShouldBe(7);
        intent.Offset.ShouldBe(3);
        intent.Transport.ShouldBe(SqlTransports.Rest);
        intent.SelectColumns.ShouldBe(["id", "name"]);
        intent.OrderBy!.Single().ShouldBe(new TableOrderBy("name", true));
        intent.Filter.ShouldNotBeNull();
        intent.Filter!.Parameters.Values.ShouldContain("x' OR '1'='1");
        intent.Filter.SqlPredicate.ShouldNotContain("OR '1'");
    }

    [Fact]
    public async Task Product_root_unordered_with_offset_is_invalid_query_option()
    {
        var f = Create(ordering: DefaultOrderingKind.None);
        var root = new TreeQueryNode(Orders, ["id"]) { Offset = 2 };

        var ex = await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), root));

        ex.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
        f.Sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Product_root_with_relation_is_access_denied()
    {
        var f = Create();
        var root = new TreeQueryNode(Orders, ["id"])
        {
            Relations = [new TreeRelationNode("items", ["id"], ["id"], true, new TreeQueryNode(Items, ["id"]))]
        };

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => f.ExecuteAsync(Caller(), root));

        ex.Message.ShouldBe("Access denied.");
        f.Sql.Requests.ShouldBeEmpty();
        f.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task Product_related_to_a_plain_root_is_access_denied()
    {
        var f = Create();
        var root = new TreeQueryNode(Plain, ["id"])
        {
            Relations = [new TreeRelationNode("orders", ["id"], ["id"], true, new TreeQueryNode(Orders, ["id"]))]
        };

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => f.ExecuteAsync(Caller(), root));

        ex.Message.ShouldBe("Access denied.");
        f.Factory.Opened.ShouldBe(0);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task Missing_governed_sql_or_planner_denies_product_root(bool withSql, bool withPlanner)
    {
        var f = Create(withSql: withSql, withPlanner: withPlanner);

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => f.ExecuteAsync(Caller(), ProductRoot()));

        ex.Message.ShouldBe("Access denied.");
        f.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task Ungranted_and_foreign_tenant_product_answer_identical_access_denied()
    {
        var ungranted = Create(a => a[Orders] = a[Orders] with { Decision = TableAccessDecision.Denied(Orders, "no consent") });
        var foreign = Create(a => a[Orders] = a[Orders] with { Decision = TableAccessDecision.Denied(Orders, "other tenant") });

        var first = await Should.ThrowAsync<GatewayForbiddenException>(() => ungranted.ExecuteAsync(Caller(), ProductRoot()));
        var second = await Should.ThrowAsync<GatewayForbiddenException>(() => foreign.ExecuteAsync(Caller(), ProductRoot()));

        first.Message.ShouldBe("Access denied.");
        second.Message.ShouldBe(first.Message);
        second.ErrorCode.ShouldBe(first.ErrorCode);
        ungranted.Sql.Requests.ShouldBeEmpty();
        foreign.Sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Inactive_product_is_denied_identically_without_schema_timing()
    {
        var f = Create(a => a[Orders] = Allowed(Meta(Orders, "products", active: false)));

        var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => f.ExecuteAsync(Caller(), ProductRoot()));

        ex.Message.ShouldBe("Access denied.");
        f.Planner.Calls.ShouldBe(0);
        f.Sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Product_root_runs_one_pdp_one_audit_and_one_graphql_step_up()
    {
        var f = Create();

        using var doc = await f.ExecuteAsync(Caller(), ProductRoot());

        f.Resolver.Calls.Count(t => t == Orders).ShouldBe(1);
        f.Audit.Entries.Count.ShouldBe(1);
        await f.Enforcer.Received(1).EnforceAsync(Arg.Is<HitLStepUpRequest>(r => r.Surface == "http:graphql"), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Inner_step_up_skipped_only_when_outer_ticket_marked_in_scope()
    {
        var f = Create();
        var headers = new Dictionary<string, string[]> { [HitLStepUpTicketContext.TicketHeaderName] = ["ticket-1"] };

        using var doc = await f.ExecuteAsync(Caller(), ProductRoot(), headers: headers);

        // The ticket is consumed once by the channel layer (http:graphql); it is never forwarded to the inner governed read, which
        // is satisfied only by the in-scope mark the first layer leaves behind.
        await f.Enforcer.Received(1).EnforceAsync(Arg.Any<HitLStepUpRequest>(), Arg.Any<CancellationToken>());
        await f.Enforcer.Received(1).EnforceAsync(
            Arg.Is<HitLStepUpRequest>(r => r.Surface == "http:graphql" && r.SuppliedTicketId != null), Arg.Any<CancellationToken>());
        f.Requests.Single().StepUpTicketId.ShouldBeNull();
    }

    [Fact]
    public async Task Product_load_exception_propagates_unwrapped()
    {
        var thrown = new ProductLoadException("PRODUCT_LOAD_FAILED");
        var f = Create(sqlResult: _ => throw thrown);

        var ex = await Should.ThrowAsync<ProductLoadException>(() => f.ExecuteAsync(Caller(), ProductRoot()));

        ex.ShouldBeSameAs(thrown);
    }

    [Fact]
    public async Task Inner_access_denial_maps_to_same_access_denied()
    {
        Exception[] inner =
        [
            new TableNotFoundException(Orders),
            new UnauthorizedAccessException("secret detail"),
            new GatewayForbiddenException("secret detail", "SOME_CODE")
        ];

        foreach (var cause in inner)
        {
            var f = Create(sqlResult: _ => throw cause);

            var ex = await Should.ThrowAsync<GatewayForbiddenException>(() => f.ExecuteAsync(Caller(), ProductRoot()));

            ex.Message.ShouldBe("Access denied.");
            ex.ErrorCode.ShouldBe("FORBIDDEN");
            ex.InnerException.ShouldBeNull();
        }
    }

    [Fact]
    public async Task Null_principal_is_denied()
    {
        var f = Create();

        await Should.ThrowAsync<TenantUnresolvedException>(() => f.ExecuteAsync(null, ProductRoot()));

        f.Sql.Requests.ShouldBeEmpty();
        f.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task Product_count_uses_plan_count_and_memoized_decision()
    {
        var f = Create(sqlResult: _ => Rows(new Dictionary<string, object?> { [GovernedTableReadPlanner.CountColumnAlias] = 5L }));
        var opId = "op-count";

        await Should.ThrowAsync<GatewayForbiddenException>(() => f.Service.CountAsync(Caller(), ProductRoot(), null, "op-without-memo"));

        using var page = await f.ExecuteAsync(Caller(), ProductRoot(), opId);
        var count = await f.Service.CountAsync(Caller(), ProductRoot(), null, opId);

        count.ShouldBe(5L);
        f.Planner.CountCalls.ShouldBe(1);
        f.Resolver.Calls.Count(t => t == Orders).ShouldBe(1);
        f.Requests.Last().Sql.ShouldBe("SELECT planned count");
        f.Factory.Opened.ShouldBe(0);
    }

    [Fact]
    public async Task Non_product_sql_root_still_uses_connection_factory()
    {
        var f = Create();

        using var doc = await f.ExecuteAsync(Caller(), new TreeQueryNode(Plain, ["id"]) { OrderBy = [new TreeOrder("id")] });

        f.Factory.Opened.ShouldBe(1);
        f.Sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Slot_released_when_governed_sql_throws()
    {
        var gate = new CountingGate();
        var f = Create(gate: gate, sqlResult: _ => throw new InvalidOperationException("boom"));

        await Should.ThrowAsync<InvalidOperationException>(() => f.ExecuteAsync(Caller(), ProductRoot()));

        gate.Acquired.ShouldBe(1);
        gate.Released.ShouldBe(1);
    }

    [Fact]
    public async Task Order_and_column_names_never_concatenated_into_sql()
    {
        var f = Create();

        var column = new TreeQueryNode(Orders, ["id; DROP TABLE x"]);
        await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), column));

        var order = new TreeQueryNode(Orders, ["id"]) { OrderBy = [new TreeOrder("name DESC; --")] };
        await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), order));

        var filter = new TreeQueryNode(Orders, ["id"]) { Where = new TreeComparison("name\" = 1 OR \"x", TreeFilterOperator.Eq, "v") };
        await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), filter));

        f.Planner.Calls.ShouldBe(0);
        f.Sql.Requests.ShouldBeEmpty();

        // The statement text is the planner's text and nothing else.
        using var ok = await f.ExecuteAsync(Caller(), ProductRoot());
        f.Requests.Single().Sql.ShouldBe("SELECT planned");
    }

    private static Action<Dictionary<TableIdentifier, ResolvedTableAccess>> NameColumn(ColumnAccessLevel level) =>
        a => a[Orders] = a[Orders] with
        {
            Decision = TableAccessDecision.Allowed(
                Orders,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["name"] = level
                })
        };

    private static TreeQueryNode FilteredOn(string column) =>
        new(Orders, ["id"]) { Where = new TreeComparison(column, TreeFilterOperator.Eq, "v"), OrderBy = [new TreeOrder("id")] };

    [Fact]
    public async Task Denied_and_unknown_filter_columns_answer_identically()
    {
        var f = Create(NameColumn(ColumnAccessLevel.Deny));

        var denied = await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), FilteredOn("name")));
        var unknown = await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), FilteredOn("nope")));

        denied.Message.ShouldBe(unknown.Message);
        denied.ErrorCode.ShouldBe(unknown.ErrorCode);
        f.Planner.Calls.ShouldBe(0);
        f.Sql.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Masked_filter_column_is_rejected_by_the_real_planner_like_an_unknown_one()
    {
        var f = Create(NameColumn(ColumnAccessLevel.Mask), realPlanner: new GovernedTableReadPlanner());

        var masked = await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), FilteredOn("name")));
        var unknown = await Should.ThrowAsync<GatewayInvalidQueryException>(() => f.ExecuteAsync(Caller(), FilteredOn("nope")));

        masked.Message.ShouldBe(unknown.Message);
        masked.ErrorCode.ShouldBe(unknown.ErrorCode);
        f.Sql.Requests.ShouldBeEmpty();
    }
}
