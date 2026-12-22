using Autheris.Application.Products;
using Autheris.Application.Runtime.Hosting;
using Autheris.Application.State;
using Autheris.Application.State.Caching.TableCache;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>A cached product result is bound to the definition (and column classes) it was loaded under; any other result counts as not loaded.</summary>
[Trait("Category", "Security")]
public sealed class ProductResultBindingTests
{
    private readonly ProductHarness _h = new();
    private readonly RecordingCacheStore _store = new();
    private readonly TableCacheCatalog _catalog = new();
    private readonly ScriptedRunner _runner = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 18, 10, 0, 0, TimeSpan.Zero));

    private ProductLoadService Service() => new(_h.Store, _runner, _store, _catalog, ProductHarness.LeasingCluster(), _h.Audit, _time);

    private Task<DataProduct> PutAsync(string sql, LoadSettings load) =>
        _h.Service.PutAsync(new ProductPutRequest(_h.Caller(ProductHarness.Admin, admin: true), "sales", "orders_view", DataProductKind.View, sql, ProductHarness.Bob, load));

    [Fact]
    public async Task Changed_definition_never_serves_the_old_result_even_when_the_reload_fails()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.OnDemand, TtlMinutes: 1));
        var service = Service();
        await service.GetResultAsync(v1);

        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", new LoadSettings(LoadMode.OnDemand, TtlMinutes: 1));
        _runner.Failure = _ => new InvalidOperationException("source down");

        await Should.ThrowAsync<ProductLoadException>(() => service.GetResultAsync(v2));
        _catalog.GetAll().ShouldBeEmpty("the result of the earlier definition is evicted");
        _store.Evicted.ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Changed_definition_is_reloaded_before_a_fresh_result_is_served()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.OnDemand, TtlMinutes: 60));
        var service = Service();
        await service.GetResultAsync(v1);
        _runner.Calls.ShouldBe(1);

        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", new LoadSettings(LoadMode.OnDemand, TtlMinutes: 60));
        await service.GetResultAsync(v2);

        _runner.Calls.ShouldBe(2);
        await service.GetResultAsync(v2);
        _runner.Calls.ShouldBe(2, "the new result is bound to the new definition and served");
    }

    [Fact]
    public async Task Result_without_a_binding_counts_as_not_loaded()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(1)));
        var service = Service();
        await service.LoadAsync(v1);
        _catalog.TryGet(ProductSource.CacheKey("sales", "orders_view"), out var meta).ShouldBeTrue();
        _catalog.Upsert(meta! with { DefinitionBinding = null });

        service.LoadedAt(v1).ShouldBeNull();
        (await Should.ThrowAsync<ProductLoadException>(() => service.GetResultAsync(v1))).Code.ShouldBe(ProductErrorCodes.Unavailable);
    }

    [Fact]
    public async Task Scheduler_treats_a_result_of_another_definition_as_due_at_once()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(1)));
        var loader = Service();
        var job = new ProductScheduleJob(_h.Store, loader, NullLogger<ProductScheduleJob>.Instance, _time);
        await loader.LoadAsync(v1);
        job.IsDue(v1).ShouldBeFalse();

        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", v1.Load);

        job.IsDue(v2).ShouldBeTrue("the attempt just made does not hold back a load of the new definition");
    }

    [Fact]
    public async Task Scheduler_loads_a_changed_product_even_after_a_read_evicted_the_old_result()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(24)));
        var loader = Service();
        var job = new ProductScheduleJob(_h.Store, loader, NullLogger<ProductScheduleJob>.Instance, _time);
        await loader.LoadAsync(v1);
        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", v1.Load);

        (await Should.ThrowAsync<ProductLoadException>(() => loader.GetResultAsync(v2))).Code.ShouldBe(ProductErrorCodes.Unavailable);

        job.IsDue(v2).ShouldBeTrue("a product without a result of its definition does not wait for the interval");
    }

    [Fact]
    public async Task Scheduler_retries_a_failed_reload_after_a_short_backoff_not_on_every_tick_and_not_after_a_whole_interval()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(24)));
        var loader = Service();
        var job = new ProductScheduleJob(_h.Store, loader, NullLogger<ProductScheduleJob>.Instance, _time);
        await loader.LoadAsync(v1);
        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", v1.Load);
        _runner.Failure = _ => new InvalidOperationException("source down");
        await Should.ThrowAsync<ProductLoadException>(() => loader.LoadAsync(v2));

        job.IsDue(v2).ShouldBeFalse("the failed attempt is not repeated on the next tick");
        _time.Advance(TimeSpan.FromMinutes(6));
        job.IsDue(v2).ShouldBeTrue("the retry does not wait for the whole interval");
    }

    [Fact]
    public async Task A_reader_with_an_older_product_row_does_not_evict_the_result_of_the_current_definition()
    {
        var v1 = await PutAsync("SELECT id FROM crm.public.orders", new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromHours(24)));
        var loader = Service();
        var v2 = await PutAsync("SELECT total AS id FROM crm.public.orders", v1.Load);
        await loader.LoadAsync(v2);

        await Should.ThrowAsync<ProductLoadException>(() => loader.GetResultAsync(v1));

        loader.LoadedAt(v2).ShouldNotBeNull("the result of the current definition stays");
    }
}
