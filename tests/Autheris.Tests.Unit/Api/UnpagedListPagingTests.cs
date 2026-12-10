namespace Autheris.Tests.Unit.Api;

using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Products;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Identity.Attributes;
using Autheris.Tests.Unit.Products;
using Autheris.Tests.Unit.TestSupport;
using Autheris.Tests.Unit.VirtualFilters;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// The common cursor, limit and envelope convention on the lists that load their rows in memory: virtual filters, caller attributes,
/// governance domains, catalog containers and data products (list and discovery). Rows are authorized before they are counted or sliced.
/// </summary>
public sealed class UnpagedListPagingTests
{
    private const string Tenant = "tenant-a";
    private const string CallerSid = "S-1-5-21-700-1001";

    private static readonly DateTimeOffset T0 = new(2026, 11, 22, 10, 0, 0, TimeSpan.Zero);

    private static readonly ListCursorCodec Codec = new(
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "unpaged-list-paging-test-key-0123456789" } },
        }),
        new TestHostEnvironment("Production"));

    public static TheoryData<string> Routes => new()
    {
        "virtual-filters",
        "caller-attributes",
        "domains",
        "containers",
        "products",
        "product-discovery",
    };

    public static TheoryData<string> TotalRoutes => new() { "virtual-filters", "caller-attributes", "containers" };

    public static TheoryData<string, string> Replays => new()
    {
        { "virtual-filters", "caller-attributes" },
        { "caller-attributes", "virtual-filters" },
        { "domains", "containers" },
        { "containers", "domains" },
        { "products", "product-discovery" },
        { "product-discovery", "products" },
    };

    public static TheoryData<string, string> LegacyNames
    {
        get
        {
            var data = new TheoryData<string, string>();
            foreach (var route in new[] { "virtual-filters", "caller-attributes", "domains", "containers", "products", "product-discovery" })
            {
                foreach (var name in new[] { "after", "pageSize", "offset" })
                {
                    data.Add(route, name);
                }
            }

            return data;
        }
    }

    private sealed record Reply(int Status, string Body)
    {
        public JsonElement Root => JsonDocument.Parse(Body).RootElement;

        public List<string> Ids(Func<JsonElement, string> idOf) => [.. Root.GetProperty("items").EnumerateArray().Select(idOf)];

        public string? NextCursor => Root.GetProperty("nextCursor").GetString();
    }

    private sealed class Scenario(Func<bool, IReadOnlyList<(string Name, string Value)>, Task<Reply>> list, Func<JsonElement, string> idOf) : IDisposable
    {
        public Func<bool, IReadOnlyList<(string Name, string Value)>, Task<Reply>> List { get; } = list;

        public Func<JsonElement, string> IdOf { get; } = idOf;

        /// <summary>Rows the authorized caller may see.</summary>
        public HashSet<string> Visible { get; init; } = [];

        /// <summary>Rows the authorized caller must never see, count or have in a cursor.</summary>
        public HashSet<string> Hidden { get; init; } = [];

        /// <summary>The route has a caller that is refused or sees nothing.</summary>
        public bool HasRestrictedCaller { get; init; }

        public List<IDisposable> Disposables { get; } = [];

        public void Dispose()
        {
            foreach (var disposable in Disposables)
            {
                disposable.Dispose();
            }
        }
    }

    private static DefaultHttpContext Ctx(string role, string sid = CallerSid, params (string Name, string Value)[] query)
    {
        var services = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Codec).BuildServiceProvider();
        var claims = new List<Claim> { new(ClaimTypes.PrimarySid, sid), new("tenant_id", Tenant), new(ClaimTypes.Role, role) };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"));
        var context = new DefaultHttpContext { User = principal, RequestServices = services };
        var security = SecurityPrincipalContext.FromPrincipal(principal, overrideTenant: new TenantId(Tenant)) with
        {
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(role is "ClusterAdmin" or "GovernanceAdmin" ? [] : [role]),
            ClusterRoles = new HashSet<string>(role is "ClusterAdmin" or "GovernanceAdmin" ? [role] : []),
            GroupResolutionStatus = GroupResolutionStatus.Complete,
        };
        context.Items[SecurityPrincipalContext.ItemKey] = security;
        context.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(Tenant);
        context.Request.Query = new QueryCollection(query.ToDictionary(static q => q.Name, static q => new StringValues(q.Value)));
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<Reply> RunAsync(DefaultHttpContext context, IResult result)
    {
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return new Reply(context.Response.StatusCode, await new StreamReader(context.Response.Body).ReadToEndAsync());
    }

    private static string Role(bool authorized) => authorized ? "GovernanceAdmin" : "Consumer";

    private static VirtualFilter Filter(string name, string tenant) =>
        VirtualFilterTestData.DavidFilter(name) with { TenantId = new TenantId(tenant) };

    private sealed class SnapshotVirtualFilterRepository(IReadOnlyList<VirtualFilter> filters) : IVirtualFilterRepository
    {
        public Task<VirtualFilterSnapshot> LoadSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(new VirtualFilterSnapshot(1, filters, []));

        public Task<long> GetGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L);

        public Task ApplyAsync(VirtualFilterChangeSet changes, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class SnapshotCallerAttributeRepository(IReadOnlyList<CallerAttributeRecord> attributes) : ICallerAttributeRepository
    {
        public Task<CallerAttributeStoreSnapshot> LoadCallerAttributeSnapshotAsync(CancellationToken ct = default) =>
            Task.FromResult(new CallerAttributeStoreSnapshot(1, attributes, []));

        public Task<long> GetCallerAttributeGenerationAsync(CancellationToken ct = default) => Task.FromResult(1L);

        public Task<CallerAttributeChangeResult> SaveDefinitionAsync(
            CallerAttributeDefinition definition, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<CallerAttributeChangeResult> DeleteDefinitionAsync(
            TenantId tenant, string name, AuditLogEntry? audit = null, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<CallerAttributeChangeResult> SaveServiceSetAsync(
            TenantId tenant, string applicationId, string attributeName, IReadOnlyList<string> values, string actor, DateTimeOffset at, AuditLogEntry? audit = null, IReadOnlyList<string>? expectedHashes = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class EmptyCallerAttributeRegistry : ICallerAttributeRegistry
    {
        public ValueTask<CallerAttributeSnapshot> GetAsync(CancellationToken ct) => ValueTask.FromResult(new CallerAttributeSnapshot(1, [], []));

        public void Invalidate()
        {
        }
    }

    private sealed class EmptyPolicyRepo : IAccessPolicySettingsRepository
    {
        public Task<StoredTenantAccessPolicy?> GetAsync(TenantId tenant, CancellationToken ct = default) =>
            Task.FromResult<StoredTenantAccessPolicy?>(null);

        public Task<AccessPolicyWriteResult> UpsertAsync(TenantId tenant, TenantAccessPolicyUpdate settings, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> DeleteIfVersionAsync(TenantId tenant, int expectedVersion, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private static Scenario VirtualFilters()
    {
        // The hidden tenant sorts before the caller's tenant, so a slice taken before the tenant filter would be short.
        var filters = new List<VirtualFilter> { Filter("h1", "tenant-0"), Filter("h2", "tenant-0") };
        filters.AddRange(Enumerable.Range(1, 5).Select(i => Filter($"v{i}", Tenant)));
        var service = new VirtualFilterAdministrationService(new SnapshotVirtualFilterRepository(filters), new InMemoryAuditLogRepository());
        return new Scenario(
            async (authorized, query) =>
            {
                var ctx = Ctx(Role(authorized), CallerSid, [.. query]);
                return await RunAsync(ctx, await VirtualFilterEndpoints.ListAsync(ctx, service));
            },
            static item => item.GetProperty("name").GetString()!)
        {
            Visible = [.. Enumerable.Range(1, 5).Select(i => $"v{i}")],
            Hidden = ["h1", "h2"],
            HasRestrictedCaller = true,
        };
    }

    private static Scenario CallerAttributes()
    {
        var records = new List<CallerAttributeRecord>();
        foreach (var name in new[] { "h1", "h2" })
        {
            records.Add(Record(name, "tenant-0"));
        }

        records.AddRange(Enumerable.Range(1, 5).Select(i => Record($"v{i}", Tenant)));
        var options = Options.Create(new GatewayOptions { CallerAttributes = CallerAttributeTestSupport.Options() });
        var service = new CallerAttributeAdministrationService(
            new SnapshotCallerAttributeRepository(records), new EmptyCallerAttributeRegistry(), new InMemoryAuditLogRepository(), options, TimeProvider.System, []);
        return new Scenario(
            async (authorized, query) =>
            {
                var ctx = Ctx(Role(authorized), CallerSid, [.. query]);
                return await RunAsync(ctx, await CallerAttributeAdminEndpoints.ListAsync(ctx, service));
            },
            static item => item.GetProperty("name").GetString()!)
        {
            Visible = [.. Enumerable.Range(1, 5).Select(i => $"v{i}")],
            Hidden = ["h1", "h2"],
            HasRestrictedCaller = true,
        };

        static CallerAttributeRecord Record(string name, string tenant) =>
            new(CallerAttributeTestSupport.Definition(name, tenant: new TenantId(tenant)), "creator", null, null, T0);
    }

    private static Scenario Domains()
    {
        var domains = new FakeContainerDomainRepository();
        foreach (var name in new[] { "x1", "x2" })
        {
            domains.Add(new TenantId("tenant-b"), name, CatalogVisibilityMode.Open);
        }

        for (var i = 1; i <= 5; i++)
        {
            domains.Add(new TenantId(Tenant), $"d{i}", CatalogVisibilityMode.Open);
        }

        GovernanceDomainService Service(bool governance)
        {
            var audit = new InMemoryAuditWriter();
            var policy = new AccessPolicySettingsProvider(new EmptyPolicyRepo(), Options.Create(new AccessPolicyOptions()), audit, new FakeTimeProvider(T0));
            return new GovernanceDomainService(
                domains, new InMemoryTableMetadataRepository(), new Autheris.Tests.Unit.Governance.FakeConsentRepository(), audit,
                new FakeGovernanceCapabilities(governance), policy, timeProvider: new FakeTimeProvider(T0));
        }

        var allowed = Service(true);
        var refused = Service(false);
        return new Scenario(
            async (authorized, query) =>
            {
                var ctx = Ctx(Role(authorized), CallerSid, [.. query]);
                return await RunAsync(ctx, await GovernanceDomainEndpoints.ListDomainsAsync(ctx, authorized ? allowed : refused, CancellationToken.None));
            },
            static item => item.GetProperty("name").GetString()!)
        {
            Visible = [.. Enumerable.Range(1, 5).Select(i => $"d{i}")],
            Hidden = ["x1", "x2"],
            HasRestrictedCaller = true,
        };
    }

    private static Scenario Containers()
    {
        var domains = new FakeContainerDomainRepository();
        var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        var provider = new ContainerVisibilitySnapshotProvider(
            domains, new FakeCatalogGrantRepository(), new Autheris.Tests.Unit.Governance.FakeConsentRepository(), new FakeGovernanceCapabilities(), epochs);

        // the system domain and another tenant's domain are never listed or counted
        domains.Add(new TenantId(Tenant), "Unassigned", CatalogVisibilityMode.OnRequest, unassigned: true);
        domains.Add(new TenantId("tenant-b"), "foreign", CatalogVisibilityMode.Open);
        for (var i = 1; i <= 5; i++)
        {
            domains.Add(new TenantId(Tenant), $"c{i}", CatalogVisibilityMode.Open);
        }

        var service = new ContainerCatalogService(provider);
        var scenario = new Scenario(
            async (_, query) =>
            {
                var ctx = Ctx("Consumer", CallerSid, [.. query]);
                return await RunAsync(ctx, await CatalogApiEndpoints.ListContainersAsync(ctx, null, service, CancellationToken.None));
            },
            static item => item.GetProperty("name").GetString()!)
        {
            Visible = [.. Enumerable.Range(1, 5).Select(i => $"c{i}")],
            Hidden = ["Unassigned", "foreign"],
        };
        scenario.Disposables.Add(provider);
        scenario.Disposables.Add(epochs);
        return scenario;
    }

    private static async Task<Scenario> ProductsAsync(bool discovery)
    {
        var harness = new ProductHarness();
        harness.Owned[ProductHarness.Alice.Value] = [ProductHarness.Customers, ProductHarness.Orders];
        harness.Owned[ProductHarness.Bob.Value] = [ProductHarness.Customers, ProductHarness.Orders];

        // Bob's products sort before Alice's and are hidden from her, so a slice taken before visibility would be short.
        // The names are long enough that a random cursor token in the body can never contain them by chance.
        foreach (var name in new[] { "a_hidden_one", "a_hidden_two" })
        {
            await harness.Service.PutAsync(harness.Put(harness.Caller(ProductHarness.Bob), ProductHarness.CustomerOrders, name: name));
        }

        foreach (var i in Enumerable.Range(1, 5))
        {
            await harness.Service.PutAsync(harness.Put(harness.Caller(ProductHarness.Alice), ProductHarness.CustomerOrders, name: $"p{i}"));
        }

        var discoveryService = new ProductDiscoveryService(harness.Store, new GrantedReaders(), new FixedRefreshTimes(T0), harness.Cursors, new FakeTimeProvider(T0));
        return new Scenario(
            async (authorized, query) =>
            {
                var sid = authorized ? ProductHarness.Alice.Value : ProductHarness.Carol.Value;
                var ctx = Ctx("Consumer", sid, [.. query]);
                var result = discovery
                    ? await ProductEndpoints.DiscoverAsync(ctx, discoveryService)
                    : await ProductEndpoints.ListAsync(ctx, harness.Service);
                return await RunAsync(ctx, result);
            },
            static item => item.GetProperty("name").GetString()!)
        {
            Visible = [.. Enumerable.Range(1, 5).Select(i => $"p{i}")],
            Hidden = ["a_hidden_one", "a_hidden_two"],
            HasRestrictedCaller = true,
        };
    }

    private static async Task<Scenario> BuildAsync(string route) => route switch
    {
        "virtual-filters" => VirtualFilters(),
        "caller-attributes" => CallerAttributes(),
        "domains" => Domains(),
        "containers" => Containers(),
        "products" => await ProductsAsync(discovery: false),
        "product-discovery" => await ProductsAsync(discovery: true),
        _ => throw new ArgumentOutOfRangeException(nameof(route), route, null),
    };

    private static async Task<List<string>> CollectAsync(Scenario scenario, int limit)
    {
        var ids = new List<string>();
        string? cursor = null;
        for (var guard = 0; guard < 20; guard++)
        {
            var query = new List<(string, string)> { ("limit", limit.ToString(System.Globalization.CultureInfo.InvariantCulture)) };
            if (cursor is not null)
            {
                query.Add(("cursor", cursor));
            }

            var reply = await scenario.List(true, query);
            reply.Status.ShouldBe(StatusCodes.Status200OK, reply.Body);
            ids.AddRange(reply.Ids(scenario.IdOf));
            cursor = reply.NextCursor;
            if (cursor is null)
            {
                return ids;
            }
        }

        throw new InvalidOperationException("The listing did not end.");
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task Pages_Are_Disjoint_And_Last_Page_Has_Null_NextCursor(string route)
    {
        using var scenario = await BuildAsync(route);

        var first = await scenario.List(true, [("limit", "2")]);
        first.Status.ShouldBe(StatusCodes.Status200OK, first.Body);
        var firstIds = first.Ids(scenario.IdOf);
        firstIds.Count.ShouldBe(2);
        var cursor = first.NextCursor.ShouldNotBeNull();

        var second = await scenario.List(true, [("limit", "2"), ("cursor", cursor)]);
        second.Status.ShouldBe(StatusCodes.Status200OK, second.Body);
        second.Ids(scenario.IdOf).Intersect(firstIds).ShouldBeEmpty();

        var all = await CollectAsync(scenario, 2);
        all.Count.ShouldBe(scenario.Visible.Count);
        all.ToHashSet().ShouldBe(scenario.Visible);

        // a page that holds every row ends the listing
        var whole = await scenario.List(true, [("limit", "50")]);
        whole.Ids(scenario.IdOf).Count.ShouldBe(scenario.Visible.Count);
        whole.NextCursor.ShouldBeNull();
    }

    [Theory]
    [MemberData(nameof(Routes))]
    [Trait("Category", "Security")]
    public async Task Authorization_Applied_Before_Slice(string route)
    {
        using var scenario = await BuildAsync(route);

        if (scenario.HasRestrictedCaller)
        {
            var refused = await scenario.List(false, [("limit", "2")]);
            if (refused.Status == StatusCodes.Status200OK)
            {
                refused.Ids(scenario.IdOf).ShouldBeEmpty("a caller without access gets no rows");
                refused.NextCursor.ShouldBeNull();
            }
            else
            {
                refused.Status.ShouldBe(StatusCodes.Status403Forbidden);
            }

            // ids are matched as JSON string values: a bare substring check collides with random trace identifiers in a problem body
            foreach (var hidden in scenario.Hidden)
            {
                refused.Body.ShouldNotContain($"\"{hidden}\"", Case.Sensitive);
            }
        }

        // hidden rows never take a place in the window: the first page is full of visible rows
        var first = await scenario.List(true, [("limit", "2")]);
        var firstIds = first.Ids(scenario.IdOf);
        firstIds.Count.ShouldBe(2);
        firstIds.ShouldAllBe(id => scenario.Visible.Contains(id));

        var all = await CollectAsync(scenario, 2);
        all.ShouldNotContain(id => scenario.Hidden.Contains(id));
        all.Count.ShouldBe(scenario.Visible.Count);

        // a cursor carries a position only: it names no hidden row
        var cursor = first.NextCursor.ShouldNotBeNull();
        var payload = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(PadBase64(cursor.Split('.')[1])));
        foreach (var hidden in scenario.Hidden)
        {
            payload.ShouldNotContain(hidden);
        }
    }

    [Theory]
    [MemberData(nameof(TotalRoutes))]
    [Trait("Category", "Security")]
    public async Task TotalCount_Excludes_Hidden_Rows(string route)
    {
        using var scenario = await BuildAsync(route);

        var first = await scenario.List(true, [("limit", "2")]);
        first.Root.GetProperty("totalCount").GetInt32().ShouldBe(scenario.Visible.Count);

        var second = await scenario.List(true, [("limit", "2"), ("cursor", first.NextCursor!)]);
        second.Root.GetProperty("totalCount").GetInt32().ShouldBe(scenario.Visible.Count);
    }

    [Theory]
    [InlineData("10001")]
    [InlineData("99999999999")]
    [InlineData("-1")]
    [InlineData("abc")]
    [Trait("Category", "Security")]
    public async Task Offset_Above_Max_Rejected(string position)
    {
        using var scenario = await BuildAsync("domains");
        var codec = Codec;

        // the domain list position is an offset; a signed cursor above the cap is still refused
        var binding = new ListCursorBinding(Tenant, CallerSid, GovernanceDomainEndpoints.DomainsListRouteId, ListCursorBinding.ComputeFilterHash([]));
        var reply = await scenario.List(true, [("cursor", codec.Encode(position, binding))]);

        reply.Status.ShouldBe(StatusCodes.Status400BadRequest);
        reply.Body.ShouldContain("INVALID_CURSOR");
        reply.Body.ShouldNotContain(position);

        // the cap itself is a valid position
        var atMax = await scenario.List(true, [("cursor", codec.Encode("10000", binding))]);
        atMax.Status.ShouldBe(StatusCodes.Status200OK, atMax.Body);
        atMax.Ids(scenario.IdOf).ShouldBeEmpty();
    }

    [Theory]
    [MemberData(nameof(Replays))]
    [Trait("Category", "Security")]
    public async Task Cursor_Replay_Across_Routes_Rejected(string source, string target)
    {
        using var from = await BuildAsync(source);
        using var to = await BuildAsync(target);
        var cursor = (await from.List(true, [("limit", "2")])).NextCursor.ShouldNotBeNull();

        // the route that issued it continues
        (await from.List(true, [("limit", "2"), ("cursor", cursor)])).Status.ShouldBe(StatusCodes.Status200OK);

        // the same caller, tenant and query on another route is refused with the one fixed answer
        var replay = await to.List(true, [("limit", "2"), ("cursor", cursor)]);
        replay.Status.ShouldBe(StatusCodes.Status400BadRequest);
        replay.Body.ShouldContain("INVALID_CURSOR");
        replay.Body.ShouldNotContain(cursor);
    }

    [Theory]
    [MemberData(nameof(LegacyNames))]
    [Trait("Category", "Security")]
    public async Task Legacy_After_PageSize_Offset_Return_400(string route, string name)
    {
        using var scenario = await BuildAsync(route);

        var reply = await scenario.List(true, [(name, "7")]);

        reply.Status.ShouldBe(StatusCodes.Status400BadRequest);
        reply.Body.ShouldContain("INVALID_QUERY");
        reply.Body.ShouldNotContain("\"7\"");
    }

    [Theory]
    [MemberData(nameof(Routes))]
    public async Task Limit_Outside_Range_Returns_400(string route)
    {
        using var scenario = await BuildAsync(route);

        foreach (var limit in new[] { "0", "201", "-1", "x" })
        {
            (await scenario.List(true, [("limit", limit)])).Status.ShouldBe(StatusCodes.Status400BadRequest, limit);
        }
    }

    private static string PadBase64(string base64Url)
    {
        var s = base64Url.Replace('-', '+').Replace('_', '/');
        return s.PadRight(s.Length + ((4 - (s.Length % 4)) % 4), '=');
    }
}
