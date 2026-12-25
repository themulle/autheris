using System.Globalization;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.Services;
using Autheris.Application.State.Caching.TableCache;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.TableCache;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Caching.TableCache;
using Autheris.Tests.Unit.Governance.Classification;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// Reads of a data product through the access decision, the result router, the loader, the cache sweep and a real cache store: a product
/// recovers from a failed load by itself, and access rules stay closed while it cannot be served.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProductAvailabilityTests : IDisposable
{
    private static readonly TimeSpan PastBackoff = TimeSpan.FromSeconds(11);
    private static readonly TableIdentifier ProductObject = ProductSource.ObjectOf("sales", "orders_view");

    private readonly ProductHarness _h = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);
    private readonly ScriptedRunner _runner = new();
    private readonly SwitchableBaseObjects _baseObjects = new();
    private readonly TableCacheCatalog _catalog = new();
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "autheris_product_" + Guid.NewGuid().ToString("N"));
    private readonly TableCacheOptions _options;
    private readonly AccessDecisionPoint _pdp;
    private ITableCacheStore _store;
    private ProductLoadService _loader;
    private TableCacheManager _cache;

    public ProductAvailabilityTests()
    {
        _options = new TableCacheOptions
        {
            Enabled = true, PersistentDirectory = _directory, DefaultMemoryLimitMb = 256, DefaultDiskLimitMb = 100,
            Encryption = new TableCacheEncryptionOptions { Enabled = false }
        };
        _h.CatalogObjects.Now = _time.GetUtcNow;
        _pdp = new AccessDecisionPoint(
            Options.Create(new GatewayOptions()), new ConsentResolutionService(), new TestInMemoryConsentRepository(
            [
                new Consent
                {
                    Id = Guid.NewGuid(), TableIdentifier = ProductObject, GranteeType = GranteeType.User, GranteeSid = ProductHarness.Carol, Effect = ConsentEffect.Allow,
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(30)
                }
            ], filterWindow: true),
            new TestNoOpConsentCache(), mandatoryFilters: new NoOpMandatoryRowFilterResolver(), productRepository: _h.Store);
        (_store, _loader, _cache) = Node(persistent: false);
    }

    public void Dispose()
    {
        (_store as IDisposable)?.Dispose();
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Theory]
    [InlineData(LoadMode.Live)]
    [InlineData(LoadMode.OnDemand)]
    public async Task Failed_first_load_is_repeated_by_a_later_read(LoadMode mode)
    {
        await CreateAsync(new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0));
        _runner.Failure = _ => new InvalidOperationException("source down");
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);

        _runner.Failure = _ => null;
        _time.Advance(PastBackoff);

        (await ReadAsync()).ShouldBe("1,2");
        (await StatusAsync()).ShouldBe(DataProductStatus.Active);
    }

    [Fact]
    public async Task Failure_after_the_last_result_left_the_cache_is_repeated_by_a_later_read()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        (await ReadAsync()).ShouldBe("1,2");
        _time.Advance(TimeSpan.FromHours(2));
        await _cache.EvictExpiredAsync();
        _runner.Failure = _ => new InvalidOperationException("source down");
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);

        _runner.Failure = _ => null;
        _time.Advance(PastBackoff);

        (await ReadAsync()).ShouldBe("1,2");
    }

    [Fact]
    public async Task Reads_of_a_failing_source_wait_for_the_backoff()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        _runner.Failure = _ => new InvalidOperationException("source down");

        for (var i = 0; i < 5; i++)
        {
            (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);
        }

        _runner.Calls.ShouldBe(1);
        _time.Advance(PastBackoff);
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);
        _runner.Calls.ShouldBe(2);
    }

    [Fact]
    public async Task Changed_definition_is_loaded_without_waiting_for_the_backoff_of_the_old_one()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        _runner.Failure = call => call == 1 ? new InvalidOperationException("source down") : null;
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);

        await _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id, total FROM crm.public.orders", ProductHarness.Bob,
            new LoadSettings(LoadMode.Live)));

        (await ReadAsync()).ShouldBe("1,2");
    }

    [Fact]
    public async Task Cache_sweep_keeps_the_last_result_while_max_staleness_allows_it()
    {
        await CreateAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10, MaxStalenessMinutes: 60));
        (await ReadAsync()).ShouldBe("1,2");
        _runner.Failure = _ => new InvalidOperationException("source down");

        _time.Advance(TimeSpan.FromMinutes(40));
        await _cache.EvictExpiredAsync();
        (await ReadAsync()).ShouldBe("1,2");

        _time.Advance(TimeSpan.FromMinutes(30));
        (await ReadAsync()).ShouldBe(ProductErrorCodes.Stale);
        await _cache.EvictExpiredAsync();
        _catalog.GetAll().ShouldBeEmpty("a result that is never served again leaves the cache");
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);

        _runner.Failure = _ => null;
        _time.Advance(PastBackoff);
        (await ReadAsync()).ShouldBe("1,2");
    }

    [Theory]
    [InlineData(LoadMode.Live)]
    [InlineData(LoadMode.OnDemand)]
    public async Task Cache_sweep_removes_a_result_without_max_staleness_some_time_after_its_ttl(LoadMode mode)
    {
        await CreateAsync(new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0));
        (await ReadAsync()).ShouldBe("1,2");
        _runner.Failure = _ => new InvalidOperationException("source down");

        _time.Advance(TimeSpan.FromMinutes(12));
        await _cache.EvictExpiredAsync();
        (await ReadAsync()).ShouldBe("1,2");

        _time.Advance(TimeSpan.FromMinutes(30));
        await _cache.EvictExpiredAsync();
        _catalog.GetAll().ShouldBeEmpty();
    }

    [Fact]
    public async Task Max_staleness_below_the_ttl_loads_again()
    {
        await CreateAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 60, MaxStalenessMinutes: 30));
        (await ReadAsync()).ShouldBe("1,2");

        _time.Advance(TimeSpan.FromMinutes(31));

        (await ReadAsync()).ShouldBe("1,2");
        _runner.Calls.ShouldBe(2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Empty_result_replaces_the_previous_rows(bool persistent)
    {
        (_store as IDisposable)?.Dispose();
        (_store, _loader, _cache) = Node(persistent);
        var product = await CreateAsync(new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(1)));
        await _loader.LoadAsync(product);
        (await ReadAsync()).ShouldBe("1,2");

        _runner.Rows = _ => [];
        _time.Advance(TimeSpan.FromHours(1));
        await _loader.LoadAsync((await _h.Store.GetProductAsync("sales", "orders_view"))!);

        (await ReadAsync()).ShouldBe(string.Empty);
        (await ReadAsync("SELECT COALESCE(SUM(id), 0) FROM ")).ShouldBe("0", "the columns keep their types");
        (await StatusAsync()).ShouldBe(DataProductStatus.Active);

        _runner.Rows = _ => [[3L, "c"]];
        _time.Advance(TimeSpan.FromHours(1));
        await _loader.LoadAsync((await _h.Store.GetProductAsync("sales", "orders_view"))!);
        (await ReadAsync()).ShouldBe("3");
    }

    [Theory]
    [InlineData(LoadMode.Live)]
    [InlineData(LoadMode.OnDemand)]
    public async Task Product_of_an_inactive_base_object_is_denied_until_the_base_object_is_active_again(LoadMode mode)
    {
        await CreateAsync(new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0));
        (await ReadAsync()).ShouldBe("1,2");

        _baseObjects.Active = false;
        (await ReadAsync()).ShouldBe(ProductErrorCodes.BaseObjectInactive);
        (await ReadAsync()).ShouldBe("TABLE_INACTIVE");

        _time.Advance(PastBackoff);
        await TickAsync();
        (await ReadAsync()).ShouldBe("TABLE_INACTIVE");
        _runner.Calls.ShouldBe(1);

        _baseObjects.Active = true;
        await TickAsync();
        _runner.Calls.ShouldBe(1, "the tick only lets reads through again; the next read loads");
        (await ReadAsync()).ShouldBe("1,2");
    }

    [Theory]
    [InlineData(LoadMode.Schedule)]
    [InlineData(LoadMode.OnDemand)]
    public async Task Stale_result_is_not_served_once_a_base_object_is_inactive(LoadMode mode)
    {
        var product = await CreateAsync(new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0, Interval: mode == LoadMode.Schedule ? TimeSpan.FromHours(1) : null));
        await _loader.LoadAsync(product);
        _time.Advance(TimeSpan.FromMinutes(11));
        _runner.Failure = _ => new InvalidOperationException("source down");
        await Should.ThrowAsync<ProductLoadException>(async () => await _loader.LoadAsync((await _h.Store.GetProductAsync("sales", "orders_view"))!));
        (await ReadAsync()).ShouldBe("1,2");

        _baseObjects.Active = false;

        (await ReadAsync()).ShouldBe(ProductErrorCodes.BaseObjectInactive);
        (await ReadAsync()).ShouldBe("TABLE_INACTIVE");
    }

    [Fact]
    public async Task Product_that_an_earlier_version_left_invalid_is_readable_after_a_tick()
    {
        var product = await CreateAsync(new LoadSettings(LoadMode.Live));
        var invalid = product with { Status = DataProductStatus.Invalid };
        await _h.Store.ReplaceProductAsync(invalid, product.Version, null);
        await _h.CatalogObjects.PersistAsync(invalid);
        (await ReadAsync()).ShouldBe("TABLE_INACTIVE");

        await TickAsync();

        (await ReadAsync()).ShouldBe("1,2");
    }

    [Fact]
    public async Task Retired_product_stays_denied_after_a_tick()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        await _h.Service.RetireAsync(_h.Caller(ProductHarness.Bob), "sales", "orders_view");

        await TickAsync();

        (await ReadAsync()).ShouldBe("TABLE_INACTIVE");
        _runner.Calls.ShouldBe(0);
    }

    private (ITableCacheStore Store, ProductLoadService Loader, TableCacheManager Cache) Node(bool persistent)
    {
        ITableCacheStore store = persistent
            ? new DuckDbPersistentTableCacheStore(Options.Create(_options))
            : new InMemoryTableCacheStore(Options.Create(_options));
        return (
            store,
            new ProductLoadService(_h.Store, _runner, store, _catalog, ProductHarness.LeasingCluster(), _h.Audit, _time, catalogStore: _h.CatalogObjects, baseObjects: _baseObjects),
            new TableCacheManager(_catalog, store, Options.Create(_options), timeProvider: _time));
    }

    private Task<DataProduct> CreateAsync(LoadSettings load) => _h.Service.PutAsync(new ProductPutRequest(
        _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id FROM crm.public.orders", ProductHarness.Bob, load));

    private async Task<DataProductStatus> StatusAsync() => (await _h.Store.GetProductAsync("sales", "orders_view"))!.Status;

    private Task TickAsync() => new ProductScheduleJob(_h.Store, _loader, NullLogger<ProductScheduleJob>.Instance, _time)
        .ExecuteAsync(new ClusterJobContext(1, new StubLease()), CancellationToken.None);

    /// <summary>The rows a granted caller reads, or the code of the denial or of the failed load.</summary>
    private async Task<string> ReadAsync(string query = "SELECT id FROM ")
    {
        var decision = await _pdp.DecideAsync(new AccessRequest(Caller(), _h.CatalogObjects.Objects[ProductObject], AccessOperation.Read, AccessTransport.Rest));
        if (!decision.IsAllowed)
        {
            return decision.Reasons[0].Code;
        }

        try
        {
            var route = await new ProductResultRouter(_h.Store, _loader, _catalog).RouteAsync(ProductObject);
            var connection = await _store.LeaseReaderConnectionAsync(ProductObject);
            try
            {
                await using var command = connection.CreateCommand();
                command.CommandText = $"{query}\"{route.InternalStorageTarget}\" ORDER BY 1";
                await using var reader = await command.ExecuteReaderAsync();
                var values = new List<string>();
                while (await reader.ReadAsync())
                {
                    values.Add(Convert.ToString(reader.GetValue(0), CultureInfo.InvariantCulture)!);
                }

                return string.Join(',', values);
            }
            finally
            {
                _store.ReturnReaderConnection(ProductObject, connection);
            }
        }
        catch (ProductLoadException ex)
        {
            return ex.Code;
        }
    }

    private static SecurityPrincipalContext Caller() => new()
    {
        IsAuthenticated = true,
        UserSid = ProductHarness.Carol,
        GroupSids = new HashSet<Sid>(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        Roles = new HashSet<string>(),
        AuthenticationScheme = "Bearer"
    };
}
