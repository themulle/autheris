using System.Globalization;
using System.Security.Claims;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.Services;
using Autheris.Application.State;
using Autheris.Application.State.Caching.TableCache;
using Autheris.Domain.Caching.TableCache;
using Autheris.Domain.Connectors;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.TableCache;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Caching.TableCache;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Governance.Classification;
using Autheris.Tests.Unit.Security;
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
    private readonly IDistributedClusterStateProvider _cluster;
    private int _leaseAttempts;
    private bool _segmentIsProtected;
    private string? _segmentMask;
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
        var leases = new InMemoryClusterStateProvider(_time); // one load of a product at a time, over all nodes
        _cluster = NullFake.Create<IDistributedClusterStateProvider>((m, args) =>
        {
            if (m.Name != nameof(IDistributedClusterStateProvider.TryAcquireLeaseAsync))
            {
                return NullFake.UseDefault;
            }

            Interlocked.Increment(ref _leaseAttempts);
            return new ValueTask<IDistributedLease?>(leases.TryAcquireLeaseAsync((string)args![0]!, (TimeSpan)args[1]!, (CancellationToken)args[2]!).AsTask());
        });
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

    [Theory]
    [InlineData("limits")]
    [InlineData("load settings")]
    public async Task Changed_limits_or_load_settings_end_the_pause_at_once(string change)
    {
        await PutAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10), new ProductLimits(MaxRows: 1));
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LimitExceeded);
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LimitExceeded);
        _runner.Calls.ShouldBe(1);

        await (change == "limits"
            ? PutAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10), new ProductLimits(MaxRows: 1000))
            : PutAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 20), new ProductLimits(MaxRows: 1)));

        (await ReadAsync()).ShouldBe(change == "limits" ? "1,2" : ProductErrorCodes.LimitExceeded);
        _runner.Calls.ShouldBe(2);
        (await ReadAsync()).ShouldBe(change == "limits" ? "1,2" : ProductErrorCodes.LimitExceeded);
        _runner.Calls.ShouldBe(2, "the pause is only over once per change");

        Task PutAsync(LoadSettings load, ProductLimits limits) => _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id FROM crm.public.orders", ProductHarness.Bob, load, limits));
    }

    [Fact]
    public async Task Read_of_a_current_result_looks_the_product_up_once_after_the_decision()
    {
        await CreateAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10));
        (await ReadAsync()).ShouldBe("1,2");
        var decision = await DecideAsync();
        var before = _h.Store.GetProductCalls;

        (await ReadDecidedAsync(decision)).ShouldBe("1,2");

        (_h.Store.GetProductCalls - before).ShouldBe(1);
    }

    [Fact]
    public async Task Cache_entry_is_replaced_only_while_it_is_the_one_that_was_read()
    {
        await CreateAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10));
        (await ReadAsync()).ShouldBe("1,2");
        _catalog.TryGet(ProductObject, out var seen).ShouldBeTrue();
        var newer = seen! with { ActiveViewName = "newer" };

        _catalog.Upsert(newer);
        _catalog.TryReplace(seen, seen with { DefinitionBinding = "older" }).ShouldBeFalse();
        _catalog.TryGet(ProductObject, out var kept).ShouldBeTrue();
        kept.ShouldBeSameAs(newer);
        _catalog.TryReplace(newer, newer with { DefinitionBinding = "same" }).ShouldBeTrue();
        _catalog.Remove(ProductObject);
        _catalog.TryReplace(newer, newer).ShouldBeFalse("a removed entry does not come back");
    }

    [Theory]
    [InlineData(false, 10, 7)] // 10 s, 20 s, 40 s, ... up to 5 minutes
    [InlineData(true, 60, 8)] // 1 minute, 2 minutes, ... up to 15 minutes
    public async Task Pause_after_a_failed_load_grows_with_every_failure(bool lasting, int minutes, int maxLoads)
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        _runner.Failure = _ => lasting ? new ProductLoadException(ProductErrorCodes.LimitExceeded) : new InvalidOperationException("source down");

        for (var i = 0; i < minutes * 12; i++)
        {
            (await ReadAsync()).ShouldBe(lasting ? ProductErrorCodes.LimitExceeded : ProductErrorCodes.LoadFailed);
            _time.Advance(TimeSpan.FromSeconds(5));
        }

        _runner.Calls.ShouldBeInRange(4, maxLoads);

        // A repaired source is used again after the longest pause at the latest, and the next failure starts over.
        _runner.Failure = _ => null;
        _time.Advance(TimeSpan.FromMinutes(15));
        (await ReadAsync()).ShouldBe("1,2");
        _runner.Failure = _ => new InvalidOperationException("source down");
        _time.Advance(PastBackoff);
        var before = _runner.Calls;
        await ReadAsync();
        _time.Advance(PastBackoff);
        await ReadAsync();
        _runner.Calls.ShouldBe(before + 2);
    }

    [Fact]
    public async Task Definition_that_the_source_refuses_is_not_loaded_again_after_the_short_pause()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        _runner.Failure = _ => new Autheris.Application.Sql.WebSqlPolicyException("The statement uses a construct that is not permitted.");
        (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);

        for (var i = 0; i < 4; i++)
        {
            _time.Advance(PastBackoff);
            (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);
        }

        _runner.Calls.ShouldBe(1);
        (await StatusAsync()).ShouldBe(DataProductStatus.Stale, "it is recorded at once, because waiting does not repair it");
    }

    [Fact]
    public async Task Single_failed_load_does_not_rewrite_the_product_and_repeated_ones_do_it_once()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        (await ReadAsync()).ShouldBe("1,2");
        var version = (await _h.Store.GetProductAsync("sales", "orders_view"))!.Version;
        var writes = _h.CatalogObjects.Persists;
        _runner.Failure = _ => new InvalidOperationException("source down");

        _time.Advance(PastBackoff);
        await ReadAsync();
        (await StatusAsync()).ShouldBe(DataProductStatus.Active);
        (await _h.Store.GetProductAsync("sales", "orders_view"))!.Version.ShouldBe(version);
        _h.CatalogObjects.Persists.ShouldBe(writes);

        for (var i = 0; i < 6; i++)
        {
            _time.Advance(TimeSpan.FromMinutes(6));
            await ReadAsync();
        }

        (await StatusAsync()).ShouldBe(DataProductStatus.Stale);
        _h.CatalogObjects.Persists.ShouldBe(writes + 1);
    }

    [Fact]
    public async Task Node_that_cannot_reach_the_source_neither_stops_nor_rewrites_the_product_of_the_others()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        var catalog = new TableCacheCatalog();
        var (store, healthy, _) = Node(persistent: false, catalog);
        using var disposable = (IDisposable)store;
        var version = (await _h.Store.GetProductAsync("sales", "orders_view"))!.Version;
        var writes = _h.CatalogObjects.Persists;
        var failingNodeLoads = 0;

        for (var i = 0; i < 30; i++)
        {
            var before = _runner.Calls;
            _runner.Failure = _ => new InvalidOperationException("this node cannot reach the source");
            (await ReadAsync()).ShouldBe(ProductErrorCodes.LoadFailed);
            failingNodeLoads += _runner.Calls - before;

            _runner.Failure = _ => null;
            (await ReadOnAsync(healthy, catalog, store)).ShouldBe("1,2");
            _time.Advance(PastBackoff);
        }

        failingNodeLoads.ShouldBeLessThanOrEqualTo(6);
        ((await _h.Store.GetProductAsync("sales", "orders_view"))!.Version - version).ShouldBeLessThanOrEqualTo(2, "one row of failures is recorded once");
        (_h.CatalogObjects.Persists - writes).ShouldBeLessThanOrEqualTo(2);
    }

    [Fact]
    public async Task Live_result_bridges_a_short_interruption_only()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        (await ReadAsync()).ShouldBe("1,2");
        _runner.Failure = _ => new InvalidOperationException("source down");

        _time.Advance(TimeSpan.FromSeconds(30));
        (await ReadAsync()).ShouldBe("1,2");

        _time.Advance(TimeSpan.FromSeconds(40));
        (await ReadAsync()).ShouldBe(ProductErrorCodes.Stale, "without a sweep of the cache in between");
    }

    [Fact]
    public async Task Rows_of_a_failed_reload_are_reported_with_their_load_time()
    {
        await CreateAsync(new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10));
        var loadedAt = _time.GetUtcNow();
        using (var current = StaleReads.Collect())
        {
            (await ReadAsync()).ShouldBe("1,2");
            current.AsOf.ShouldBeNull();
        }

        _runner.Failure = _ => new InvalidOperationException("source down");
        _time.Advance(TimeSpan.FromMinutes(12));

        using var stale = StaleReads.Collect();
        (await ReadAsync()).ShouldBe("1,2");
        stale.AsOf.ShouldBe(loadedAt);
    }

    /// <summary>The stored rows were masked by the old rule, so they are loaded again and never serve as a fallback, although no class changed.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Result_is_not_served_after_the_mask_of_a_base_column_changed(bool sourceDown)
    {
        await _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id, segment FROM crm.public.customers", ProductHarness.Bob,
            new LoadSettings(LoadMode.OnDemand, TtlMinutes: 10)));
        (await ReadAsync()).ShouldBe("1,2");
        (await ReadAsync()).ShouldBe("1,2");
        var loads = _runner.Calls;

        _segmentMask = "another mask";
        _runner.Failure = _ => sourceDown ? new InvalidOperationException("source down") : null;

        (await ReadAsync()).ShouldBe(ProductErrorCodes.DefinitionChanged);
        if (sourceDown)
        {
            (await ReadAsync()).ShouldNotBe("1,2");
        }
        else
        {
            (await ReadAsync()).ShouldBe("1,2");
            _runner.Calls.ShouldBe(loads + 1);
        }
    }

    [Theory]
    [InlineData(LoadMode.Live, false)]
    [InlineData(LoadMode.Live, true)]
    [InlineData(LoadMode.OnDemand, false)]
    public async Task First_read_after_a_base_column_was_classified_never_returns_it_in_clear(LoadMode mode, bool sourceDown)
    {
        await _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id, segment FROM crm.public.customers", ProductHarness.Bob,
            new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0)));
        (await DecideAsync()).GetColumnAccess("segment").ShouldBe(ColumnAccessLevel.Clear);
        (await ReadAsync()).ShouldBe("1,2");

        _segmentIsProtected = true;
        _time.Advance(TimeSpan.FromSeconds(6)); // a live result is loaded again now, an onDemand result is still current
        _runner.Failure = _ => sourceDown ? new InvalidOperationException("source down") : null;
        var decision = await DecideAsync();
        var first = await ReadDecidedAsync(decision);
        if (decision.GetColumnAccess("segment") == ColumnAccessLevel.Clear)
        {
            first.ShouldNotBe("1,2");
        }

        var second = await DecideAsync();
        second.GetColumnAccess("segment").ShouldBe(ColumnAccessLevel.Mask);
        if (!sourceDown)
        {
            first.ShouldBe(ProductErrorCodes.DefinitionChanged);
            (await ReadDecidedAsync(second)).ShouldBe("1,2");
        }
    }

    [Fact]
    public async Task Rows_that_a_new_definition_put_into_the_view_before_they_were_read_are_not_returned()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        (await ReadAsync()).ShouldBe("1,2");
        var decision = await DecideAsync();

        var result = await ReadDecidedAsync(decision, _loader, _catalog, _store, beforeRows: async () =>
        {
            await _h.Service.PutAsync(new ProductPutRequest(
                _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT total AS id FROM crm.public.orders", ProductHarness.Bob,
                new LoadSettings(LoadMode.Live)));
            _runner.Rows = static _ => [[7L, "new"]];
            _time.Advance(TimeSpan.FromSeconds(1));
            await _loader.LoadAsync((await _h.Store.GetProductAsync("sales", "orders_view"))!);
        });

        result.ShouldBe(ProductErrorCodes.DefinitionChanged);
        (await ReadAsync()).ShouldBe("7");
    }

    [Fact]
    public async Task Reader_of_a_new_definition_never_gets_the_rows_of_a_running_load_of_the_old_one()
    {
        await CreateAsync(new LoadSettings(LoadMode.Live));
        _runner.Rows = static call => call == 1 ? [[1L, "old"]] : [[7L, "new"]];
        _runner.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var oldReader = Task.Run(() => ReadAsync());
        await _runner.Started.Task;

        await _h.Service.PutAsync(new ProductPutRequest(
            _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT total AS id FROM crm.public.orders", ProductHarness.Bob,
            new LoadSettings(LoadMode.Live)));
        var newReader = Task.Run(() => ReadAsync());
        await WaitHelper.WaitUntil(() => Volatile.Read(ref _leaseAttempts) >= 2, TimeSpan.FromSeconds(30)); // it waits for the running load to end
        _time.Advance(TimeSpan.FromSeconds(1));
        _runner.Gate.SetResult();

        (await newReader).ShouldBe("7");
        (await oldReader).ShouldNotBe("7", "a caller who was decided on the old definition gets no rows of the new one");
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
        _time.Advance(PastBackoff * 2); // the second failure in a row
        (await ReadAsync()).ShouldBe("1,2");
    }

    [Theory]
    [InlineData(LoadMode.Live, 30)]
    [InlineData(LoadMode.OnDemand, 12 * 60)]
    public async Task Cache_sweep_removes_a_result_without_max_staleness_some_time_after_its_ttl(LoadMode mode, int stillServedSeconds)
    {
        await CreateAsync(new LoadSettings(mode, TtlMinutes: mode == LoadMode.OnDemand ? 10 : 0));
        (await ReadAsync()).ShouldBe("1,2");
        _runner.Failure = _ => new InvalidOperationException("source down");

        _time.Advance(TimeSpan.FromSeconds(stillServedSeconds));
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

    /// <summary>A read by a caller who is decided and routed on another node: own cache and own loader, the same products.</summary>
    private async Task<string> ReadOnAsync(ProductLoadService loader, TableCacheCatalog catalog, ITableCacheStore store)
    {
        var decision = await DecideAsync();
        return decision.IsAllowed ? await ReadDecidedAsync(decision, loader, catalog, store) : decision.Reasons[0].Code;
    }

    private (ITableCacheStore Store, ProductLoadService Loader, TableCacheManager Cache) Node(bool persistent, TableCacheCatalog? catalog = null)
    {
        catalog ??= _catalog;
        ITableCacheStore store = persistent
            ? new DuckDbPersistentTableCacheStore(Options.Create(_options))
            : new InMemoryTableCacheStore(Options.Create(_options));
        return (
            store,
            new ProductLoadService(
                _h.Store, _runner, store, catalog, _cluster, _h.Audit, _time, catalogStore: _h.CatalogObjects, baseObjects: _baseObjects,
                escalator: new ProductColumnClassEscalator(new SwitchableColumns(() => _segmentIsProtected, () => _segmentMask))),
            new TableCacheManager(catalog, store, Options.Create(_options), timeProvider: _time));
    }

    private Task<DataProduct> CreateAsync(LoadSettings load) => _h.Service.PutAsync(new ProductPutRequest(
        _h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, "SELECT id FROM crm.public.orders", ProductHarness.Bob, load));

    private async Task<DataProductStatus> StatusAsync() => (await _h.Store.GetProductAsync("sales", "orders_view"))!.Status;

    private Task TickAsync() => new ProductScheduleJob(_h.Store, _loader, NullLogger<ProductScheduleJob>.Instance, _time)
        .ExecuteAsync(new ClusterJobContext(1, new StubLease()), CancellationToken.None);

    private Task<TableAccessDecision> DecideAsync() =>
        _pdp.DecideAsync(new AccessRequest(Caller(), _h.CatalogObjects.Objects[ProductObject], AccessOperation.Read, AccessTransport.Rest)).AsTask();

    /// <summary>The rows a granted caller reads, or the code of the denial or of the failed load.</summary>
    private async Task<string> ReadAsync(string? query = null)
    {
        var decision = await DecideAsync();
        return decision.IsAllowed ? await ReadDecidedAsync(decision, query) : decision.Reasons[0].Code;
    }

    private Task<string> ReadDecidedAsync(TableAccessDecision decision, string? query = null) => ReadDecidedAsync(decision, _loader, _catalog, _store, query);

    private async Task<string> ReadDecidedAsync(
        TableAccessDecision decision, ProductLoadService loader, TableCacheCatalog catalog, ITableCacheStore store, string? query = null, Func<Task>? beforeRows = null)
    {
        var router = new InterruptedRouter(new ProductResultRouter(_h.Store, loader, catalog), beforeRows);
        var reader = ProductConnector.TryCreate(_h.CatalogObjects.Objects[ProductObject], router, store, null)!;
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        try
        {
            rows = await reader.RecordSource.ReadBatchAsync(
                ConnectorSplit.Default("product"), new ConnectorSessionContext(new ClaimsPrincipal(), decision, [], new Dictionary<string, object?>()));
        }
        catch (ProductLoadException ex)
        {
            return ex.Code;
        }

        if (query is null)
        {
            return string.Join(',', rows.Select(static r => Convert.ToString(r["id"], CultureInfo.InvariantCulture)));
        }

        catalog.TryGet(ProductObject, out var entry).ShouldBeTrue();
        var connection = await store.LeaseReaderConnectionAsync(ProductObject);
        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = $"{query}\"{entry!.ActiveViewName}\"";
            return Convert.ToString(await command.ExecuteScalarAsync(), CultureInfo.InvariantCulture)!;
        }
        finally
        {
            store.ReturnReaderConnection(ProductObject, connection);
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

    /// <summary>The production router with something that happens between its answer and the read of the rows.</summary>
    private sealed class InterruptedRouter(IProductResultRouter inner, Func<Task>? beforeRows) : IProductResultRouter
    {
        public async Task<TableCacheRoutingDecision> RouteAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default)
        {
            var route = await inner.RouteAsync(table, decidedBinding, ct);
            if (beforeRows is not null)
            {
                await beforeRows();
            }

            return route;
        }

        public Task EnsureUnchangedAsync(TableIdentifier table, string? decidedBinding, CancellationToken ct = default) =>
            inner.EnsureUnchangedAsync(table, decidedBinding, ct);
    }

    private sealed class SwitchableColumns(Func<bool> segmentIsProtected, Func<string?> segmentMask) : IProductCatalogColumns
    {
        public Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogColumnInfo>?>(
                [new("id", "bigint", false), new("total", "numeric", false), new("segment", "varchar", segmentIsProtected()) { Protection = segmentMask() }]);
    }
}
