using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Interceptors;
using Autheris.Tests.Unit.TestSupport;
using HotChocolate.Resolvers;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

public class DatasetFactsCollectorTests
{
    private static readonly TableIdentifier Orders = new("sales", "mart", "orders");
    private static readonly TableIdentifier Customers = new("sales", "mart", "customers");
    private static readonly TableIdentifier Products = new("sales", "mart", "products");
    private static readonly TableIdentifier Secret = new("hr", "core", "salaries");

    /// <summary>Counts batch visibility calls and answers only for the configured visible tables.</summary>
    private sealed class CountingVisibility(params TableIdentifier[] visible) : ICatalogVisibilityService
    {
        public List<IReadOnlyCollection<TableIdentifier>> Calls { get; } = [];

        public List<CatalogCaller> Callers { get; } = [];

        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<CatalogVisibleBatch> FindVisibleManyAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default)
        {
            Calls.Add(candidates.ToList());
            Callers.Add(caller);
            var rows = candidates
                .Where(c => visible.Contains(c))
                .Distinct()
                .ToDictionary(c => c, c => new CatalogVisibleRow(Meta(c), CatalogOutputShape.Full));
            return ValueTask.FromResult(CatalogVisibleBatch.Of(rows));
        }
    }

    private static TableMetadata Meta(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { Id = Guid.NewGuid(), SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = []
    };

    private static (IResolverContext Ctx, DatasetFactsCollector Collector) CreateContext(ICatalogVisibilityService visibility, string responseName)
    {
        var collector = new DatasetFactsCollector();
        var services = new ServiceCollection().AddSingleton(visibility).BuildServiceProvider();
        var contextData = new Dictionary<string, object?> { [DatasetFactsCollector.ContextKey] = collector };
        var ctx = Substitute.For<IResolverContext>();
        ctx.ContextData.Returns(contextData);
        ctx.Services.Returns(services);
        ctx.RequestAborted.Returns(CancellationToken.None);
        ctx.ResponseName.Returns(responseName);
        return (ctx, collector);
    }

    private static IGovernedTreeQueryService Tree(params DatasetAccessFacts[] facts) => new FactsOnlyTree(facts);

    private static DatasetAccessFacts Fact(TableIdentifier table, params string[] path) => new(table, path, []);

    [Fact]
    public async Task RecordTreeRoot_ManyRelationPaths_MakesOneBatchedVisibilityCallWithDistinctTables()
    {
        var visibility = new CountingVisibility(Orders, Customers, Products);
        var (ctx, collector) = CreateContext(visibility, "orders");
        var tree = Tree(
            Fact(Orders),
            Fact(Customers, "customer"),
            Fact(Products, "items", "product"),
            Fact(Customers, "items", "buyer"),
            Fact(Orders, "parent"));

        await DatasetFactsCollector.RecordTreeRootAsync(ctx, tree, new ClaimsPrincipal(new ClaimsIdentity()), null!, "op-1", truncated: false);

        visibility.Calls.Count.ShouldBe(1);
        visibility.Calls[0].ShouldBe([Orders, Customers, Products], ignoreOrder: true);
        var root = collector.Roots["orders"];
        root.Relations!.Select(r => r.Path).ShouldBe(["orders.customer", "orders.items.product", "orders.items.buyer", "orders.parent"]);
    }

    [Fact]
    public async Task RecordTreeRoot_SecondRootOnCachedTables_MakesNoFurtherCall()
    {
        var visibility = new CountingVisibility(Orders, Customers);
        var (ctx, collector) = CreateContext(visibility, "a");
        var tree = Tree(Fact(Orders), Fact(Customers, "customer"));

        await DatasetFactsCollector.RecordTreeRootAsync(ctx, tree, new ClaimsPrincipal(new ClaimsIdentity()), null!, "op-1", truncated: false);
        ctx.ResponseName.Returns("b");
        await DatasetFactsCollector.RecordTreeRootAsync(ctx, tree, new ClaimsPrincipal(new ClaimsIdentity()), null!, "op-1", truncated: false);

        visibility.Calls.Count.ShouldBe(1);
        collector.Roots.Keys.ShouldBe(["a", "b"], ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordTreeRoot_InvisibleRelationTable_IsOmittedFromBatchedFacts()
    {
        var visibility = new CountingVisibility(Orders, Customers);
        var (ctx, collector) = CreateContext(visibility, "orders");
        var principal = new ClaimsPrincipal(new ClaimsIdentity());
        var tree = Tree(Fact(Orders), Fact(Secret, "salary"), Fact(Customers, "customer"));

        await DatasetFactsCollector.RecordTreeRootAsync(ctx, tree, principal, null!, "op-1", truncated: false);

        visibility.Calls.Count.ShouldBe(1);
        visibility.Callers.Single().Principal.ShouldBeSameAs(principal);
        visibility.Callers.Single().Channel.ShouldBe(CatalogChannel.GraphQl);
        var root = collector.Roots["orders"];
        root.Relations!.Select(r => r.Path).ShouldBe(["orders.customer"]);
        root.Relations!.ShouldAllBe(r => r.Facts.Visible.Dataset != "hr.core.salaries");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RecordTreeRoot_InvisibleRootTable_RecordsNoFacts()
    {
        var visibility = new CountingVisibility(Customers);
        var (ctx, collector) = CreateContext(visibility, "orders");
        var tree = Tree(Fact(Orders), Fact(Customers, "customer"));

        await DatasetFactsCollector.RecordTreeRootAsync(ctx, tree, new ClaimsPrincipal(new ClaimsIdentity()), null!, "op-1", truncated: false);

        collector.Roots.ShouldBeEmpty();
        visibility.Calls.Count.ShouldBe(1);
    }

    /// <summary>Returns the configured dataset facts; the collector never executes the tree.</summary>
    private sealed class FactsOnlyTree(IReadOnlyList<DatasetAccessFacts> facts) : IGovernedTreeQueryService
    {
        public Task<JsonDocument> ExecuteAsync(
            ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<long> CountAsync(
            ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => [];

        public IReadOnlyList<DatasetAccessFacts> GetDatasetFacts(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => facts;

        public void ClearOperation(string operationId)
        {
        }
    }
}
