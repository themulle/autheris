using Autheris.Application.Products;
using Autheris.Application.State.Caching.TableCache;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Products;

/// <summary>
/// Characterization of the current behaviour of a scheduled product with two gateway nodes that share the governance store and have separate
/// stage-1 results (each node has its own cache catalog and cache store). It documents the gap that the refresh queue work closes: only the node
/// that ran the scheduled load serves it, the other node answers "unavailable" until it has loaded the product itself. When that work lands,
/// the second half of the first test changes to expect that both nodes serve.
/// </summary>
public sealed class ProductScheduledTwoNodesTests
{
    private readonly ProductHarness _h = new();
    private readonly ScriptedRunner _runner = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 11, 18, 10, 0, 0, TimeSpan.Zero));

    private ProductLoadService Node() =>
        new(_h.Store, _runner, new RecordingCacheStore(), new TableCacheCatalog(), ProductHarness.LeasingCluster(), _h.Audit, _time);

    private Task<DataProduct> CreateScheduledAsync() =>
        _h.Service.PutAsync(new ProductPutRequest(
            new ProductCaller(ProductHarness.Admin, true, false, true), "sales", "orders_view", DataProductKind.View, "SELECT id FROM crm.public.orders", ProductHarness.Bob,
            new LoadSettings(LoadMode.Schedule, Interval: TimeSpan.FromMinutes(10))));

    [Fact]
    public async Task Only_the_node_that_ran_the_scheduled_load_serves_it()
    {
        var product = await CreateScheduledAsync();
        var nodeA = Node();
        var nodeB = Node();

        await nodeA.LoadAsync(product);

        (await nodeA.GetResultAsync(product)).Stale.ShouldBeFalse("the node that loaded the product serves its result");
        var ex = await Should.ThrowAsync<ProductLoadException>(() => nodeB.GetResultAsync(product));
        ex.Code.ShouldBe(ProductErrorCodes.Unavailable, "the other node holds no result of the scheduled product and does not load it on demand");
        _runner.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task A_node_serves_a_scheduled_product_after_it_loaded_it_itself()
    {
        var product = await CreateScheduledAsync();
        var nodeB = Node();

        await Should.ThrowAsync<ProductLoadException>(() => nodeB.GetResultAsync(product));
        await nodeB.LoadAsync(product);

        (await nodeB.GetResultAsync(product)).Stale.ShouldBeFalse();
        _runner.Calls.ShouldBe(1);
    }
}
