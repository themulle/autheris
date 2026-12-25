using Autheris.Application.Governance.ProductLifecycle;
using Autheris.Application.Products;
using Autheris.Application.State.Caching.TableCache;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>The loader writes the load history, and the schedule tick consumes the durable refresh requests.</summary>
public sealed class ProductLoadHistoryAndRefreshTests
{
    private readonly ProductHarness _h = new();
    private readonly ScriptedRunner _runner = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 18, 10, 0, 0, TimeSpan.Zero));
    private readonly Runs _runs = new();
    private readonly Queue _queue = new();

    private sealed class Runs : IProductLoadRunStore
    {
        public List<ProductLoadRun> Recorded { get; } = [];

        public bool Fail { get; set; }

        public Task RecordAsync(ProductLoadRun run, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("history down");
            }

            Recorded.Add(run);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<ProductLoadRun>> ListAsync(Guid productId, int limit, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ProductLoadRun>>(Recorded);

        public Task<IReadOnlyList<ProductLoadSummary>> SummarizeAsync(DateTimeOffset since, Guid? productId, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ProductLoadSummary>>([]);

        public Task<int> PurgeAsync(DateTimeOffset olderThan, CancellationToken ct = default) => Task.FromResult(0);
    }

    private sealed class Queue : IProductRefreshQueue
    {
        public List<ProductRefreshRequest> Pending { get; } = [];

        public Task<bool> RequestAsync(ProductRefreshRequest request, CancellationToken ct = default)
        {
            Pending.RemoveAll(r => r.ProductId == request.ProductId);
            Pending.Add(request);
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<ProductRefreshRequest>> ListDueAsync(DateTimeOffset now, int limit, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ProductRefreshRequest>>([.. Pending.Where(r => r.NotBefore is null || r.NotBefore <= now).Take(limit)]);

        public Task<bool> TryCompleteAsync(Guid productId, DateTimeOffset requestedAt, CancellationToken ct = default) =>
            Task.FromResult(Pending.RemoveAll(r => r.ProductId == productId && r.RequestedAt == requestedAt) > 0);
    }

    private ProductLoadService Loader() =>
        new(_h.Store, _runner, new RecordingCacheStore(), new TableCacheCatalog(), ProductHarness.LeasingCluster(), _h.Audit, _time)
        {
            History = new ProductLoadHistory(_runs, "node-1", Microsoft.Extensions.Logging.Abstractions.NullLogger<ProductLoadHistory>.Instance, _time),
        };

    private Task<DataProduct> CreateAsync(string name = "orders_view", LoadSettings? load = null) =>
        _h.Service.PutAsync(new ProductPutRequest(
            new ProductCaller(ProductHarness.Admin, true, false, true), "sales", name, DataProductKind.View, "SELECT id FROM crm.public.orders", ProductHarness.Bob,
            load ?? new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromMinutes(10))));

    [Fact]
    public async Task A_successful_and_a_failed_load_are_written_to_the_history_with_their_trigger()
    {
        var product = await CreateAsync();
        var loader = Loader();

        await loader.LoadAsync(product, ProductLoadTrigger.Schedule);
        _runner.Failure = _ => new InvalidOperationException("source down");
        await Should.ThrowAsync<ProductLoadException>(() => loader.LoadAsync(product, ProductLoadTrigger.Refresh));

        _runs.Recorded.Select(r => (r.TriggerKind, r.Succeeded, r.ErrorCode)).ShouldBe([("SCHEDULE", true, null), ("REFRESH", false, ProductErrorCodes.LoadFailed)]);
        _runs.Recorded.ShouldAllBe(r => r.NodeId == "node-1" && r.ProductId == product.Id);
    }

    [Fact]
    public async Task A_history_that_cannot_be_written_never_fails_the_load()
    {
        var product = await CreateAsync();
        _runs.Fail = true;

        var result = await Loader().LoadAsync(product);

        result.Stale.ShouldBeFalse();
    }

    [Fact]
    public async Task The_tick_loads_a_requested_product_once_and_takes_the_request_off()
    {
        var product = await CreateAsync(load: new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromDays(1)));
        await _queue.RequestAsync(new ProductRefreshRequest(product.Id, "ci", "S-1", _time.GetUtcNow(), null));
        var loader = Loader();
        var job = new ProductScheduleJob(_h.Store, loader, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProductScheduleJob>.Instance, _time)
        {
            Refresh = new ProductRefreshConsumer(_queue, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProductRefreshConsumer>.Instance, _time),
        };

        await job.ExecuteAsync(new Autheris.Application.Runtime.Hosting.ClusterJobContext(1, new StubLease()), CancellationToken.None);

        _queue.Pending.ShouldBeEmpty();
        _runs.Recorded.Select(r => r.TriggerKind).ShouldContain("REFRESH");
        _runner.Calls.ShouldBe(1, "the refresh loaded it and the schedule found it fresh");
    }

    [Fact]
    public async Task A_request_for_a_product_that_cannot_be_loaded_or_that_fails_is_taken_off_without_a_retry_loop()
    {
        var product = await CreateAsync();
        await _queue.RequestAsync(new ProductRefreshRequest(product.Id, null, "S-1", _time.GetUtcNow(), null));
        await _queue.RequestAsync(new ProductRefreshRequest(Guid.NewGuid(), null, "S-1", _time.GetUtcNow(), null));
        _runner.Failure = _ => new InvalidOperationException("source down");

        var loaded = await new ProductRefreshConsumer(_queue, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProductRefreshConsumer>.Instance, _time).ProcessAsync(_h.Store, Loader(), CancellationToken.None);

        loaded.ShouldBe(0);
        _queue.Pending.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_request_that_is_not_yet_due_stays_queued()
    {
        var product = await CreateAsync();
        await _queue.RequestAsync(new ProductRefreshRequest(product.Id, null, "S-1", _time.GetUtcNow(), _time.GetUtcNow().AddHours(1)));

        await new ProductRefreshConsumer(_queue, Microsoft.Extensions.Logging.Abstractions.NullLogger<ProductRefreshConsumer>.Instance, _time).ProcessAsync(_h.Store, Loader(), CancellationToken.None);

        _queue.Pending.Count.ShouldBe(1);
        _runner.Calls.ShouldBe(0);
    }
}
