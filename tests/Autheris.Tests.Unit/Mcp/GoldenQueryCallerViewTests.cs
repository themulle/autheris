namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The shared caller view: transitive relation walk, hidden identifiers of every reached dataset and fail-closed resolution.</summary>
public sealed class GoldenQueryCallerViewTests
{
    private static readonly TableIdentifier Orders = new("warehouse", "dbo", "orders");
    private static readonly TableIdentifier Customers = new("warehouse", "dbo", "customers");
    private static readonly TableIdentifier Accounts = new("warehouse", "dbo", "accounts");

    [Fact]
    [Trait("Category", "Security")]
    public async Task Two_hop_relation_to_hidden_dataset_drops_example()
    {
        const string query = "{ orders { id customer { name account { number } } } }";

        (await Serve(query, visible: [Orders, Customers])).ShouldBeEmpty();
        (await Serve(query, visible: [Orders, Customers, Accounts])).Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Hidden_column_of_a_reached_dataset_drops_example()
    {
        var hidden = new Dictionary<TableIdentifier, string[]> { [Customers] = ["secret"] };

        (await Serve("{ orders { customer { secret } } }", hidden: hidden)).ShouldBeEmpty();
        (await Serve("{ orders { customer { sec: secret } } }", hidden: hidden)).ShouldBeEmpty();
        (await Serve("{ orders { customer { name } } }", hidden: hidden)).Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Hidden_column_of_the_owner_drops_example()
    {
        var hidden = new Dictionary<TableIdentifier, string[]> { [Orders] = ["amount"] };

        (await Serve("{ orders { id amount } }", hidden: hidden)).ShouldBeEmpty();
        (await Serve("{ orders { id } }", hidden: hidden)).Count.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("{ orders(where: { customer: { secret: { eq: \"x\" } } }) { id } }", true, 0)]
    [InlineData("{ orders(where: { customer: { secret: { eq: \"x\" } } }) { id } }", false, 0)]
    [InlineData("{ orders(where: { and: [{ customer: { name: { eq: \"x\" } } }] }) { id } }", true, 1)]
    [InlineData("{ orders(orderBy: { amount: ASC }) { id } }", true, 1)]
    public async Task Filter_arguments_are_walked_over_the_relations(string query, bool customersVisible, int expected)
    {
        var hidden = new Dictionary<TableIdentifier, string[]> { [Customers] = ["secret"] };
        TableIdentifier[] visible = customersVisible ? [Orders, Customers] : [Orders];

        var served = await Serve(query, visible: visible, hidden: hidden);

        served.Count.ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Hidden_name_in_variables_title_or_description_drops_example()
    {
        var hidden = new Dictionary<TableIdentifier, string[]> { [Orders] = ["salary_band"] };
        const string query = "query($w: OrdersFilter){ orders(where:$w){ id } }";

        (await Serve(query, hidden: hidden, variables: "{\"w\":{\"salary_band\":{\"eq\":\"E7\"}}}")).ShouldBeEmpty();
        (await Serve(query, hidden: hidden, title: "Orders by salary_band")).ShouldBeEmpty();
        (await Serve(query, hidden: hidden, title: "Orders by salary\u200B_band")).ShouldBeEmpty();
        (await Serve(query, hidden: hidden, description: "Filters on salary_band")).ShouldBeEmpty();
        (await Serve(query, hidden: hidden, variables: "{\"w\":{\"id\":{\"eq\":1}}}")).Count.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("{ orders { id nonsense } }")]
    [InlineData("{ orders { ... on Order { id } } }")]
    [InlineData("{ orders { ...F } } fragment F on Order { id }")]
    [InlineData("{ other { id } }")]
    [InlineData("mutation { orders { id } }")]
    [InlineData("{ orders { id ")]
    public async Task Unresolvable_entry_is_dropped(string query) => (await Serve(query)).ShouldBeEmpty();

    [Fact]
    [Trait("Category", "Security")]
    public async Task Callers_with_different_views_get_different_results_from_the_same_entry()
    {
        var service = NewService("{ orders { customer { secret } } }");
        var open = await BuildView([Orders, Customers], null);
        var restricted = await BuildView([Orders, Customers], new Dictionary<TableIdentifier, string[]> { [Customers] = ["secret"] });

        (await service.GetGoldenQueriesAsync(open.ToContext(), null, null, CancellationToken.None)).Count.ShouldBe(1);
        (await service.GetGoldenQueriesAsync(restricted.ToContext(), null, null, CancellationToken.None)).ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("{ orders { id } }", 1)]
    [InlineData("{ orders { id customer { name } } }", 0)]
    [InlineData("{ orders { ... on Order { id } } }", 0)]
    public async Task Without_graphql_mapping_only_a_flat_selection_is_served(string query, int expected)
    {
        var service = NewService(query);
        var view = await GoldenQueryCallerView.BuildAsync(
            [new GoldenQueryCallerView.Seed(Orders.Domain, Orders.TableName, Orders)],
            null,
            (t, _) => Task.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>()),
            (_, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(new HashSet<string>()),
            CancellationToken.None);

        (await service.GetGoldenQueriesAsync(view.ToContext(), null, null, CancellationToken.None)).Count.ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Datasets_beyond_the_closure_cap_serve_no_stored_entries()
    {
        var seeds = Enumerable.Range(0, GoldenQueryCallerView.MaxDatasets + 1)
            .Select(i => new GoldenQueryCallerView.Seed("warehouse", "t" + i, new TableIdentifier("warehouse", "dbo", "t" + i)))
            .ToList();
        var view = await GoldenQueryCallerView.BuildAsync(
            seeds,
            null,
            (t, _) => Task.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>()),
            (_, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(new HashSet<string>()),
            CancellationToken.None);
        var demo = new Autheris.Domain.Options.DemoDataSwitch(false);
        var repository = Substitute.For<IGoldenQueryRepository>();
        repository.GetAllEntriesAsync(Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<GoldenQueryStoreRecord>>(
        [
            new GoldenQueryStoreRecord("a", "tbl-0", "warehouse", "dbo", "t0", GoldenQuerySource.Dbt, "k0", "In", null, "{ t0 { id } }", null, new string('a', 64), DateTimeOffset.UtcNow),
            new GoldenQueryStoreRecord("b", "tbl-1", "warehouse", "dbo", "t" + GoldenQueryCallerView.MaxDatasets, GoldenQuerySource.Dbt, "k1", "Out", null, "{ t" + GoldenQueryCallerView.MaxDatasets + " { id } }", null, new string('a', 64), DateTimeOffset.UtcNow)
        ]));
        var service = new GoldenQueryService(Options.Create(new GatewayOptions()), NullLogger<GoldenQueryService>.Instance, demo, repository);

        var served = await service.GetGoldenQueriesAsync(view.ToContext(), null, null, CancellationToken.None);

        served.Select(q => q.Id).ShouldBe(["k0"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task BuildAsync_WithCandidateQueries_DiamondPathDifferentDepths_ResolvesDeepSelection()
    {
        var invoices = new TableIdentifier("warehouse", "dbo", "invoices");
        var tables = new Dictionary<TableIdentifier, GraphQlTableMapping>
        {
            [Orders] = Mapping(Orders, "warehouse_dbo_orders", ["id"], [
                new GraphQlRelationMapping("customer", Customers, false),
                new GraphQlRelationMapping("invoice", invoices, false)
            ]),
            [invoices] = Mapping(invoices, "warehouse_dbo_invoices", ["id"], [new GraphQlRelationMapping("customer", Customers, false)]),
            [Customers] = Mapping(Customers, "warehouse_dbo_customers", ["name"], [new GraphQlRelationMapping("account", Accounts, false)]),
            [Accounts] = Mapping(Accounts, "warehouse_dbo_accounts", ["number"], [])
        };
        var map = new DictGraphQlMap(tables);
        var visibleCalls = new List<IReadOnlyList<TableIdentifier>>();
        IReadOnlyCollection<GoldenQuery> candidates =
        [
            new GoldenQuery("q1", "warehouse", "orders", "Shallow", "Shallow query", "{ orders { customer { name } } }", null) { FromStore = true },
            new GoldenQuery("q2", "warehouse", "orders", "Deep", "Deep query", "{ orders { invoice { customer { account { number } } } } }", null) { FromStore = true }
        ];

        var view = await GoldenQueryCallerView.BuildAsync(
            [new GoldenQueryCallerView.Seed(Orders.Domain, Orders.TableName, Orders)],
            map,
            (targets, _) =>
            {
                visibleCalls.Add(targets);
                return Task.FromResult<IReadOnlySet<TableIdentifier>>(targets.ToHashSet());
            },
            (_, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(new HashSet<string>(StringComparer.OrdinalIgnoreCase)),
            candidates,
            defaultDataSource: null,
            CancellationToken.None);

        var ctx = view.ToContext();
        candidates.All(q => ctx.IsDatasetVisible!(q.Domain, q.TableName)).ShouldBeTrue();
        ctx.ReferencedDatasets!(candidates.First()).ShouldNotBeNull();
        ctx.ReferencedDatasets!(candidates.Last())!.ShouldContain(("warehouse", "accounts"));
        visibleCalls.SelectMany(x => x).ToHashSet().SetEquals([Customers, invoices, Accounts]).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task BuildAsync_WithCandidateQueries_HiddenTargetOrHiddenColumnOrAlias_StillDropsFailClosed()
    {
        var map = new DictGraphQlMap(new Dictionary<TableIdentifier, GraphQlTableMapping>
        {
            [Orders] = MappingOf(Orders)!,
            [Customers] = MappingOf(Customers)!,
            [Accounts] = MappingOf(Accounts)!
        });

        async Task<IReadOnlyList<GoldenQuery>> EvalAsync(string queryText, TableIdentifier[] visibleTables, Dictionary<TableIdentifier, string[]>? hidden = null, bool fromStore = true)
        {
            var entry = new GoldenQuery("q-1", Orders.Domain, Orders.TableName, "Test", "Test query", queryText, null) { FromStore = fromStore };
            var visibleSet = visibleTables.ToHashSet();
            var view = await GoldenQueryCallerView.BuildAsync(
                [new GoldenQueryCallerView.Seed(Orders.Domain, Orders.TableName, Orders)],
                map,
                (targets, _) => Task.FromResult<IReadOnlySet<TableIdentifier>>(targets.Where(visibleSet.Contains).ToHashSet()),
                (id, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(
                    id is { } ident && hidden is not null && hidden.TryGetValue(ident, out var cols)
                        ? cols.ToHashSet(StringComparer.OrdinalIgnoreCase)
                        : new HashSet<string>(StringComparer.OrdinalIgnoreCase)),
                [entry],
                defaultDataSource: null,
                CancellationToken.None);

            var ctx = view.ToContext();
            var repo = new InMemoryGoldenRepo([new GoldenQueryStoreRecord("1", "t", Orders.Domain, Orders.Schema, Orders.TableName, GoldenQuerySource.Dbt, "q-1", "Test", null, queryText, null, new string('a', 64), DateTimeOffset.UtcNow)]);
            var svc = new GoldenQueryService(Options.Create(new GatewayOptions()), NullLogger<GoldenQueryService>.Instance, new NoDemoSwitch(), repo);
            return await svc.GetGoldenQueriesAsync(ctx, Orders.Domain, Orders.TableName, CancellationToken.None);
        }

        (await EvalAsync("{ orders { customer { account { number } } } }", [Orders, Customers])).ShouldBeEmpty();
        (await EvalAsync("{ orders { customer { secAlias: secret } } }", [Orders, Customers], new() { [Customers] = ["secret"] })).ShouldBeEmpty();
        (await EvalAsync("{ orders { ...F } } fragment F on Order { id }", [Orders, Customers])).ShouldBeEmpty();
        (await EvalAsync("{ orders { broken ", [Orders, Customers])).ShouldBeEmpty();
        (await EvalAsync("{ orders { customer { name } } }", [Orders, Customers, Accounts])).Count.ShouldBe(1);
    }

    /// <summary>A stored example belongs to the table of its schema; a configured one names no schema and stands for every visible table with the name.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("dbo", new[] { "dbo" }, null, true)]
    [InlineData("hr", new[] { "dbo" }, null, false)]
    [InlineData("dbo", new[] { "dbo", "hr" }, "hr", true)]
    [InlineData("hr", new[] { "dbo", "hr" }, "hr", false)]
    [InlineData(null, new[] { "dbo" }, null, true)]
    [InlineData(null, new[] { "dbo", "hr" }, "hr", false)]
    public async Task Tables_with_one_name_in_two_schemas_are_told_apart(string? schema, string[] visible, string? secretHiddenIn, bool served)
    {
        const string text = "{ orders { id secret } }";
        TableIdentifier In(string s) => new("warehouse", s, "orders");
        var view = await GoldenQueryCallerView.BuildAsync(
            visible.Select(s => new GoldenQueryCallerView.Seed("warehouse", "orders", In(s))),
            new DictGraphQlMap(visible.ToDictionary(In, s => Mapping(In(s), "orders", ["id", "secret"], []))),
            (_, _) => Task.FromResult<IReadOnlySet<TableIdentifier>>(new HashSet<TableIdentifier>()),
            (id, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(new HashSet<string>(id == In(secretHiddenIn ?? "-") ? ["secret"] : [])),
            [new GoldenQuery("q", "warehouse", "orders", "T", "D", text) { FromStore = schema is not null, Schema = schema }],
            defaultDataSource: null,
            CancellationToken.None);
        var repo = new InMemoryGoldenRepo(schema is null ? [] : [new GoldenQueryStoreRecord("1", "t", "warehouse", schema, "orders", GoldenQuerySource.Dbt, "q", "T", null, text, null, new string('a', 64), DateTimeOffset.UtcNow)]);
        var service = new GoldenQueryService(Options.Create(new GatewayOptions()), NullLogger<GoldenQueryService>.Instance, new NoDemoSwitch(), repo);
        if (schema is null)
        {
            service.RegisterGoldenQuery(new GoldenQuery("q", "warehouse", "orders", "T", "D", text));
        }

        (await service.GetGoldenQueriesAsync(view.ToContext(), "warehouse", "orders", CancellationToken.None)).Count.ShouldBe(served ? 1 : 0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task BuildAsync_DenseHubBeyond256Relations_ReferencedRelationAtIndex300_IsServed()
    {
        var relations = new List<GraphQlRelationMapping>(300);
        var maps = new Dictionary<TableIdentifier, GraphQlTableMapping>();
        for (var i = 0; i < 300; i++)
        {
            var relTarget = new TableIdentifier("warehouse", "dbo", $"rel_{i}");
            relations.Add(new GraphQlRelationMapping($"rel_{i}", relTarget, false));
            maps[relTarget] = Mapping(relTarget, $"warehouse_dbo_rel_{i}", ["id"], []);
        }

        maps[Orders] = Mapping(Orders, "warehouse_dbo_orders", ["id"], relations);
        var map = new DictGraphQlMap(maps);
        var requestedTargets = new List<TableIdentifier>();
        var candidate = new GoldenQuery("q-290", Orders.Domain, Orders.TableName, "Target290", "Hub relation test", "{ orders { rel_290 { id } } }", null) { FromStore = true };

        var view = await GoldenQueryCallerView.BuildAsync(
            [new GoldenQueryCallerView.Seed(Orders.Domain, Orders.TableName, Orders)],
            map,
            (targets, _) =>
            {
                requestedTargets.AddRange(targets);
                return Task.FromResult<IReadOnlySet<TableIdentifier>>(targets.ToHashSet());
            },
            (_, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(new HashSet<string>(StringComparer.OrdinalIgnoreCase)),
            [candidate],
            defaultDataSource: null,
            CancellationToken.None);

        var expectedTarget = new TableIdentifier("warehouse", "dbo", "rel_290");
        requestedTargets.ShouldBe([expectedTarget]);
        var ctx = view.ToContext();
        ctx.ReferencedDatasets!(candidate).ShouldBe([("warehouse", "rel_290")]);
    }

    private sealed class DictGraphQlMap(IReadOnlyDictionary<TableIdentifier, GraphQlTableMapping> map) : IGraphQlCatalogMap
    {
        public Task<GraphQlTableMapping?> GetTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(map.TryGetValue(table, out var entry) ? entry : null);
        public Task<string?> GetRootFieldAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(map.TryGetValue(table, out var entry) ? entry.QueryField : null);
        public Task<TableIdentifier?> ResolveRootFieldAsync(string field, CancellationToken ct = default) =>
            Task.FromResult<TableIdentifier?>(null);
        public Task<IReadOnlyList<TableIdentifier>?> ResolveDocumentTablesAsync(string document, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableIdentifier>?>(null);
    }

    private sealed class InMemoryGoldenRepo(IReadOnlyList<GoldenQueryStoreRecord> rows) : IGoldenQueryRepository
    {
        public Task ReplaceForTableAsync(string tableId, GoldenQuerySource source, IReadOnlyList<GoldenQueryStoreEntry> entries, CancellationToken ct = default) =>
            Task.CompletedTask;
        public Task<IReadOnlyList<GoldenQueryStoreRecord>> GetAllEntriesAsync(CancellationToken ct = default) =>
            Task.FromResult(rows);
    }

    private sealed class NoDemoSwitch : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private static async Task<IReadOnlyList<GoldenQuery>> Serve(
        string query,
        TableIdentifier[]? visible = null,
        Dictionary<TableIdentifier, string[]>? hidden = null,
        string? variables = null,
        string title = "Example",
        string? description = null)
    {
        var view = await BuildView(visible ?? [Orders, Customers, Accounts], hidden);
        return await NewService(query, variables, title, description).GetGoldenQueriesAsync(view.ToContext(), null, null, CancellationToken.None);
    }

    private static Task<GoldenQueryCallerView> BuildView(TableIdentifier[] visible, Dictionary<TableIdentifier, string[]>? hidden)
    {
        var map = Substitute.For<IGraphQlCatalogMap>();
        map.GetTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(call => Task.FromResult(MappingOf(call.Arg<TableIdentifier>())));
        var visibleSet = visible.ToHashSet();
        return GoldenQueryCallerView.BuildAsync(
            [new GoldenQueryCallerView.Seed(Orders.Domain, Orders.TableName, Orders)],
            map,
            (targets, _) => Task.FromResult<IReadOnlySet<TableIdentifier>>(targets.Where(visibleSet.Contains).ToHashSet()),
            (id, _, _, _, _) => Task.FromResult<IReadOnlySet<string>?>(
                id is { } ident && hidden is not null && hidden.TryGetValue(ident, out var cols)
                    ? cols.ToHashSet(StringComparer.OrdinalIgnoreCase)
                    : new HashSet<string>(StringComparer.OrdinalIgnoreCase)),
            CancellationToken.None);
    }

    private static GoldenQueryService NewService(string query, string? variables = null, string title = "Example", string? description = null)
    {
        var demo = new Autheris.Domain.Options.DemoDataSwitch(false);
        var options = Options.Create(new GatewayOptions
        {
            GoldenQueries = new GoldenQueryOptions
            {
                InitialQueries = []
            }
        });
        var repository = Substitute.For<IGoldenQueryRepository>();
        repository.GetAllEntriesAsync(Arg.Any<CancellationToken>()).Returns(Task.FromResult<IReadOnlyList<GoldenQueryStoreRecord>>(
            [new GoldenQueryStoreRecord("id-1", "tbl-orders", "warehouse", "dbo", "orders", GoldenQuerySource.Dbt, "q-1", title, description, query, variables, new string('a', 64), DateTimeOffset.UtcNow)]));
        return new GoldenQueryService(options, NullLogger<GoldenQueryService>.Instance, demo, repository);
    }

    private static GraphQlTableMapping? MappingOf(TableIdentifier id)
    {
        if (id == Orders)
        {
            return Mapping(Orders, "warehouse_dbo_orders", ["id", "amount"], [new GraphQlRelationMapping("customer", Customers, false)]);
        }

        if (id == Customers)
        {
            return Mapping(Customers, "warehouse_dbo_customers", ["name", "secret"], [new GraphQlRelationMapping("account", Accounts, false)]);
        }

        return id == Accounts ? Mapping(Accounts, "warehouse_dbo_accounts", ["number"], []) : null;
    }

    private static GraphQlTableMapping Mapping(TableIdentifier id, string root, string[] columns, IReadOnlyList<GraphQlRelationMapping> relations) =>
        new(id, root, root, root + "_filter", root + "_order", columns.Select(c => new GraphQlColumnMapping(c, c, "String")).ToList(), relations);
}
