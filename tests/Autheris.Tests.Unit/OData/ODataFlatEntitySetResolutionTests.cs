namespace Autheris.Tests.Unit.OData;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.TestSupport;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Flat entity set names resolve through the caller's cached authorized table set (no catalog read per request).</summary>
public sealed class ODataFlatEntitySetResolutionTests
{
    private static readonly TableIdentifier SalesEu = new("sales", "eu_public", "orders");
    private static readonly TableIdentifier SalesEuPublic = new("sales", "eu", "public_orders");
    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");
    private static readonly TableIdentifier Foreign = new("finance", "dbo", "customers");

    private static TableMetadata Table(TableIdentifier id) => new()
    {
        Identifier = id,
        Table = new Table { SchemaName = id.Schema, TableName = id.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }],
        PrimaryKeyColumns = ["id"]
    };

    private static ClaimsPrincipal Caller() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-777"), new Claim("tenant_id", "sales")], "TestAuth"));

    private const string Root = "https://gateway.example/odata/v4";

    private static ClaimsPrincipal Caller(string sid) => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.PrimarySid, sid), new Claim("tenant_id", "sales")], "TestAuth"));

    private static (ODataHandler Handler, Counter Reads) CreateHandler(IReadOnlyList<TableMetadata> tables, params TableIdentifier[] denied) =>
        CreateHandler(tables, memoryCache: null, denied);

    private static (ODataHandler Handler, Counter Reads) CreateHandler(
        IReadOnlyList<TableMetadata> tables, Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache, params TableIdentifier[] denied) =>
        CreateHandler(tables, memoryCache, decisions: null, denied);

    private static (ODataHandler Handler, Counter Reads) CreateHandler(
        IReadOnlyList<TableMetadata> tables, Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache, Counter? decisions,
        params TableIdentifier[] denied) =>
        CreateHandler(tables, () => Task.FromResult(tables), memoryCache, decisions, denied);

    private static (ODataHandler Handler, Counter Reads) CreateHandler(
        IReadOnlyList<TableMetadata> tables, System.Func<Task<IReadOnlyList<TableMetadata>>> readAll,
        Microsoft.Extensions.Caching.Memory.IMemoryCache? memoryCache, Counter? decisions, params TableIdentifier[] denied)
    {
        var reads = new Counter();
        var repo = CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        repo.StubAllTables(_ =>
        {
            Interlocked.Increment(ref reads.Value);
            return readAll();
        });
        var deniedSet = new HashSet<TableIdentifier>(denied);
        var enforcer = new Autheris.Tests.Common.Fakes.DelegatingODataQueryPolicyEnforcer((_, meta, _, _) =>
        {
            if (decisions is not null)
            {
                Interlocked.Increment(ref decisions.Value);
            }

            return ValueTask.FromResult(deniedSet.Contains(meta.Identifier)
                ? TableAccessDecision.Denied(meta.Identifier, "denied")
                : TableAccessDecision.Allowed(meta.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true));
        });
        var execution = new Autheris.Tests.Common.Fakes.StubGatewayExecutionService
        {
            OnExecutePage = (_, table, _, _) => Task.FromResult(new TableQueryPage(
                [],
                TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
                TotalCount: null))
        };
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(call => tables.FirstOrDefault(t => t.Identifier == call.Arg<TableIdentifier>()));
        var handler = Autheris.Tests.Common.Fakes.ODataHandlerTestFactory.Create(
            repo, execution, memoryCache: memoryCache, policyEnforcer: enforcer);
        return (handler, reads);
    }

    private static async Task<string> ContextOfAsync(ODataHandler handler, ClaimsPrincipal caller, TableIdentifier table)
    {
        var result = await handler.ExecuteEntitySetQueryAsync(caller, Root, table, top: 5, skip: null, select: null, includeCount: false, headers: null);
        result.Success.ShouldBeTrue();
        return (string)((Dictionary<string, object?>)result.Payload)["@odata.context"]!;
    }

    private static string ContextFor(string entitySetName) => $"{Root}/$metadata#{entitySetName}";

    [Fact]
    public async Task Resolve_CollidingTables_BothResolveByTheirMetadataNames()
    {
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());
        var nameA = ODataEntityNames.SuffixedName(SalesEu);
        var nameB = ODataEntityNames.SuffixedName(SalesEuPublic);
        csdl.ShouldContain($"EntitySet Name=\"{nameA}\"");
        csdl.ShouldContain($"EntitySet Name=\"{nameB}\"");

        (await handler.ResolveEntitySetAsync(Caller(), nameA)).ShouldBe(SalesEu);
        (await handler.ResolveEntitySetAsync(Caller(), nameB)).ShouldBe(SalesEuPublic);
        (await handler.ResolveEntitySetAsync(Caller(), "SALES_DBO_CUSTOMERS")).ShouldBe(Customers);
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBeNull();
    }

    [Fact]
    public async Task Resolve_TwoConsecutiveRequests_ReadTheCatalogOnce()
    {
        var (handler, reads) = CreateHandler([Table(Customers), Table(SalesEu)]);

        (await handler.ResolveEntitySetAsync(Caller(), "sales_dbo_customers")).ShouldBe(Customers);
        var afterFirst = reads.Value;
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBe(SalesEu);

        afterFirst.ShouldBeGreaterThan(0);
        reads.Value.ShouldBe(afterFirst);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Resolve_UnauthorizedCollidingTable_DoesNotResolve()
    {
        // The caller is denied on one of two colliding tables: the visible one keeps its unsuffixed name (no existence oracle) and the
        // denied one resolves under no name.
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic)], SalesEuPublic);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());

        csdl.ShouldContain("EntitySet Name=\"sales_eu_public_orders\"");
        csdl.ShouldNotContain(ODataEntityNames.SuffixedName(SalesEu));
        (await handler.ResolveEntitySetAsync(Caller(), "sales_eu_public_orders")).ShouldBe(SalesEu);
        (await handler.ResolveEntitySetAsync(Caller(), ODataEntityNames.SuffixedName(SalesEuPublic))).ShouldBeNull();
    }

    // SR15-31: an entity set of another tenant never resolves.
    [Fact]
    [Trait("Category", "Security")]
    public async Task Resolve_ForeignTenantTable_DoesNotResolve()
    {
        var (handler, _) = CreateHandler([Table(Customers), Table(Foreign)]);

        (await handler.ResolveEntitySetAsync(Caller(), "finance_dbo_customers")).ShouldBeNull();
        (await handler.ResolveEntitySetAsync(new ClaimsPrincipal(new ClaimsIdentity()), "sales_dbo_customers")).ShouldBeNull();
    }

    [Fact]
    public async Task Context_CollidingAndNonCollidingTables_MatchTheMetadataNames()
    {
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());
        csdl.ShouldContain($"EntitySet Name=\"{ODataEntityNames.SuffixedName(SalesEu)}\"");
        csdl.ShouldContain("EntitySet Name=\"sales_dbo_customers\"");

        (await ContextOfAsync(handler, Caller(), SalesEu)).ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
        (await ContextOfAsync(handler, Caller(), SalesEuPublic)).ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEuPublic)));
        (await ContextOfAsync(handler, Caller(), Customers)).ShouldBe(ContextFor("sales_dbo_customers"));
    }

    [Fact]
    public async Task Context_FlatRoute_EqualsTheResolvedMetadataName()
    {
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);

        foreach (var name in new[] { ODataEntityNames.SuffixedName(SalesEu), ODataEntityNames.SuffixedName(SalesEuPublic), "sales_dbo_customers" })
        {
            var table = await handler.ResolveEntitySetAsync(Caller(), name);
            table.ShouldNotBeNull();
            (await ContextOfAsync(handler, Caller(), table.Value)).ShouldBe(ContextFor(name));
        }
    }

    [Fact]
    public async Task Context_QueriesOfManyCallers_DoNotPageTheCatalogPerQuery()
    {
        var (handler, reads) = CreateHandler([Table(SalesEu), Table(SalesEuPublic), Table(Customers)]);
        (await ContextOfAsync(handler, Caller(), SalesEu)).ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
        var afterFirst = reads.Value;

        for (var i = 0; i < 4; i++)
        {
            var caller = Caller($"S-1-5-21-{1000 + i}");
            (await ContextOfAsync(handler, caller, SalesEu)).ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
            (await ContextOfAsync(handler, caller, Customers)).ShouldBe(ContextFor("sales_dbo_customers"));
        }

        // The first query builds the principal-independent collision index for this catalog version; later queries of other callers
        // (each with a cold authorized-set entry) read no catalog page.
        afterFirst.ShouldBeGreaterThan(0);
        reads.Value.ShouldBe(afterFirst);
    }

    [Fact]
    public async Task Context_ConcurrentColdQueries_ShareOneCatalogRead()
    {
        // Issue #1795: cold callers of one catalog version wait for one shared build of the name index instead of each loading the catalog.
        var tables = new List<TableMetadata> { Table(SalesEu), Table(SalesEuPublic), Table(Customers) };
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var (handler, reads) = CreateHandler(
            tables,
            async () =>
            {
                await release.Task;
                return tables;
            },
            memoryCache: null,
            decisions: null);

        var queries = Enumerable.Range(0, 8).Select(i => ContextOfAsync(handler, Caller($"S-1-5-21-{2000 + i}"), SalesEu)).ToArray();
        reads.Value.ShouldBe(1);
        release.SetResult();

        foreach (var context in await Task.WhenAll(queries))
        {
            context.ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
        }

        reads.Value.ShouldBe(1);
    }

    [Fact]
    public async Task Context_FailedIndexBuild_IsNotCached_AndTheNextQueryRebuildsIt()
    {
        var tables = new List<TableMetadata> { Table(SalesEu), Table(SalesEuPublic) };
        var fail = 1;
        var (handler, reads) = CreateHandler(
            tables,
            () => Interlocked.Exchange(ref fail, 0) == 1
                ? Task.FromException<IReadOnlyList<TableMetadata>>(new System.InvalidOperationException("catalog unavailable"))
                : Task.FromResult<IReadOnlyList<TableMetadata>>(tables),
            memoryCache: null,
            decisions: null);

        // The failed build falls back to the base name; the failure is neither cached nor left in flight.
        (await ContextOfAsync(handler, Caller(), SalesEu)).ShouldBe(ContextFor("sales_eu_public_orders"));
        (await ContextOfAsync(handler, Caller(), SalesEu)).ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
        reads.Value.ShouldBe(2);
    }

    [Fact]
    public async Task Context_AfterCacheEviction_IsUnchanged()
    {
        var cache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions { SizeLimit = 10 * 1024 * 1024 });
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic)], cache);

        var warm = await ContextOfAsync(handler, Caller(), SalesEu);
        cache.Compact(1.0);
        var cold = await ContextOfAsync(handler, Caller(), SalesEu);

        cold.ShouldBe(warm);
        cold.ShouldBe(ContextFor(ODataEntityNames.SuffixedName(SalesEu)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Context_InvisibleCollidingTable_DoesNotChangeCallersName()
    {
        // The colliding peer exists but is denied: the caller's context keeps the unsuffixed $metadata name (no existence oracle).
        var (handler, _) = CreateHandler([Table(SalesEu), Table(SalesEuPublic)], SalesEuPublic);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());
        csdl.ShouldContain("EntitySet Name=\"sales_eu_public_orders\"");

        var context = await ContextOfAsync(handler, Caller(), SalesEu);
        context.ShouldBe(ContextFor("sales_eu_public_orders"));
        context.ShouldNotContain(ODataEntityNames.SuffixedName(SalesEu));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Context_CollidingTableInForeignDomain_DoesNotChangeCallersName()
    {
        // default.eu_public.orders and default_eu.public.orders share a base name; the second lives in a domain the sales tenant
        // never sees (not a candidate), even though the policy would allow it.
        var shared = new TableIdentifier("default", "eu_public", "orders");
        var foreign = new TableIdentifier("default_eu", "public", "orders");
        var (handler, _) = CreateHandler([Table(shared), Table(foreign)]);

        var csdl = await handler.GetMetadataCsdlAsync(Caller());
        csdl.ShouldContain("EntitySet Name=\"default_eu_public_orders\"");

        (await ContextOfAsync(handler, Caller(), shared)).ShouldBe(ContextFor("default_eu_public_orders"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Context_CollidingTableInForeignDomain_CostsNoDecisionCall()
    {
        // A collision with a table the caller is never a candidate for must not be observable through extra decision calls:
        // the context of a table colliding only with a foreign-domain table costs exactly what a non-colliding table costs.
        var shared = new TableIdentifier("default", "eu_public", "orders");
        var foreign = new TableIdentifier("default_eu", "public", "orders");
        var decisions = new Counter();
        var (handler, _) = CreateHandler([Table(shared), Table(foreign), Table(Customers)], memoryCache: null, decisions);

        await ContextOfAsync(handler, Caller(), Customers);
        var nonColliding = decisions.Value;
        await ContextOfAsync(handler, Caller(), shared);

        (decisions.Value - nonColliding).ShouldBe(nonColliding);
    }

    private sealed class Counter
    {
        public int Value;
    }
}
