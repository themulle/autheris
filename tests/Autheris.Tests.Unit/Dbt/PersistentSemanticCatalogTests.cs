namespace Autheris.Tests.Unit.Dbt;

using Autheris.Tests.Common;
using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#112 T-3.3 / T-3.5 / A1-3: the persistent, tenant-explicit semantic catalog.</summary>
public sealed class PersistentSemanticCatalogTests
{

    private static PersistentSemanticCatalog Create(
        FakeSemanticManifestStore store,
        TenancyShape? mode = TenancyShape.Multi,
        int cacheSeconds = 30,
        TimeProvider? time = null,
        ILogger<PersistentSemanticCatalog>? logger = null) =>
        new(store, Options.Create(new SemanticOptions { ManifestCacheSeconds = cacheSeconds }), SemanticCatalogTestKit.Mode(mode), logger, time);

    [Fact]
    public async Task Restart_NewInstanceOverSameStore_ReturnsMetricsAndVersion()
    {
        var store = new FakeSemanticManifestStore();
        await Create(store).RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v7", "m1", "m2"));

        var restarted = Create(store);

        (await restarted.ListMetricsAsync(null)).Select(m => m.Name).ShouldBe(["m1", "m2"]);
        (await restarted.GetManifestVersionAsync()).ShouldBe("v7");
        (await restarted.GetMetricAsync("m1"))!.Version.ShouldBe("v7");
        (await restarted.GetSemanticModelAsync("orders")).ShouldNotBeNull();
    }

    [Fact]
    public async Task ParallelFirstAccess_ReadsTheStoreOnce()
    {
        var store = new FakeSemanticManifestStore();
        await Create(store).RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));
        var before = store.GetCount;
        var catalog = Create(store);
        store.Gate = new TaskCompletionSource();

        var calls = Enumerable.Range(0, 12).Select(_ => catalog.GetMetricAsync("m1")).ToArray();
        store.Gate.SetResult();
        var results = await Task.WhenAll(calls);

        results.ShouldAllBe(m => m != null);
        (store.GetCount - before).ShouldBe(1);
    }

    [Fact]
    public async Task CacheTtl_PicksUpNewerContentHashFromAnotherNode()
    {
        var store = new FakeSemanticManifestStore();
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var nodeA = Create(store, time: time);
        var nodeB = Create(store, time: time);
        await nodeA.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));
        (await nodeB.GetManifestVersionAsync()).ShouldBe("v1");

        await nodeA.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v2", "m1", "m2"));
        (await nodeB.GetManifestVersionAsync()).ShouldBe("v1"); // inside the TTL
        time.Advance(TimeSpan.FromSeconds(31));

        (await nodeB.GetManifestVersionAsync()).ShouldBe("v2");
        (await nodeB.ListMetricsAsync(null)).Count.ShouldBe(2);
    }

    [Fact]
    public async Task CacheSecondsZero_ChecksTheStoreOnEveryAccess()
    {
        var store = new FakeSemanticManifestStore();
        var catalog = Create(store, cacheSeconds: 0);
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));
        var before = store.GetCount;

        await catalog.GetMetricAsync("m1");
        await catalog.GetMetricAsync("m1");

        (store.GetCount - before).ShouldBe(2);
    }

    [Fact]
    public async Task CorruptJson_IsAnEmptyCatalogWithAnErrorLog_NoException()
    {
        var store = new FakeSemanticManifestStore();
        store.Put(new StoredSemanticManifest("v1", new string('a', 64), SemanticManifestJson.FormatVersion, 1, 1, "{not json", "x", DateTimeOffset.UtcNow));
        var logger = new RecordingLogger<PersistentSemanticCatalog>();
        var catalog = Create(store, logger: logger);

        (await catalog.ListMetricsAsync(null)).ShouldBeEmpty();
        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
        logger.Levels.ShouldContain(LogLevel.Error);
    }

    [Fact]
    public async Task UnknownFormatVersion_IsAnEmptyCatalog()
    {
        var store = new FakeSemanticManifestStore();
        await Create(store).RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));
        var row = store.Peek()!;
        store.Put(row with { FormatVersion = SemanticManifestJson.FormatVersion + 1 });

        (await Create(store).ListMetricsAsync(null)).ShouldBeEmpty();
    }

    [Fact]
    public async Task ContentHashMismatch_IsAnEmptyCatalog()
    {
        var store = new FakeSemanticManifestStore();
        await Create(store).RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));
        store.Put(store.Peek()! with { ContentHash = new string('0', 64) });

        (await Create(store).ListMetricsAsync(null)).ShouldBeEmpty();
    }

    [Fact]
    public async Task Replace_ReImportWithoutMetricRemovesIt_AndVersionIsPerTenant()
    {
        var store = new FakeSemanticManifestStore();
        var catalog = Create(store, cacheSeconds: 0);
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("a1", "m1", "m2"));
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("b1", "m1"));

        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("a2", "m2"));

        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
        (await catalog.GetMetricAsync("m2")).ShouldNotBeNull();
        (await catalog.GetManifestVersionAsync()).ShouldBe("a2");
        (await catalog.GetManifestVersionAsync()).ShouldBe("b1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ManifestVersion_TenantA_Import_DoesNotChangeTenantBVersion()
    {
        var store = new FakeSemanticManifestStore();
        var catalog = Create(store, cacheSeconds: 0);
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("b1", "m1"));

        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("a-99", "m1"));

        (await catalog.GetManifestVersionAsync()).ShouldBe("b1");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_MultiMode_TenantB_SeesNothingOfA()
    {
        var catalog = Create(new FakeSemanticManifestStore());
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("a1", "m1"));

        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
        (await catalog.ListMetricsAsync(null)).ShouldBeEmpty();
        (await catalog.ListSemanticModelsAsync()).ShouldBeEmpty();
        (await catalog.GetSemanticModelAsync("orders")).ShouldBeNull();
        (await catalog.GetManifestVersionAsync()).ShouldBe("1.0");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_DefaultTenant_TenantsAreIsolated_DefaultTenantIncluded()
    {
        var store = new FakeSemanticManifestStore();
        var catalog = Create(store, TenancyShape.Single);

        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1"));

        store.Peek().ShouldNotBeNull();
        (await catalog.GetMetricAsync("m1")).ShouldNotBeNull();
        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
        await catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v2", "m2"));
        store.Peek().ShouldNotBeNull();
        (await catalog.GetMetricAsync("m2")).ShouldBeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData(TenancyShape.Multi)]
    [Trait("Category", "Security")]
    public async Task SemanticStore_UnsetOrUnknownMode_UnsetTenantIsRejected(TenancyShape? mode)
    {
        var catalog = Create(new FakeSemanticManifestStore(), mode);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1")));
        (await catalog.GetMetricAsync("m1")).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_NoDefaultTenant_UnsetTenantIsRejected()
    {
        var options = Options.Create(new GatewayOptions { Tenancy = new TenancyOptions() });
        var catalog = new PersistentSemanticCatalog(new FakeSemanticManifestStore(), Options.Create(new SemanticOptions()), options);

        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1")));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SemanticStore_MultiMode_UnsetTenant_Rejected()
    {
        var store = new FakeSemanticManifestStore();
        store.Put(new StoredSemanticManifest("v1", new string('a', 64), 1, 0, 1, "{}", "x", DateTimeOffset.UtcNow));
        var catalog = Create(store);

        (await catalog.ListMetricsAsync(null)).ShouldBeEmpty();
        await Should.ThrowAsync<GatewayForbiddenException>(() =>
            catalog.RegisterManifestAsync(SemanticCatalogTestKit.Manifest("v1", "m1")));
        store.GetCount.ShouldBe(0); // a rejected tenant never reaches the store
    }
}
