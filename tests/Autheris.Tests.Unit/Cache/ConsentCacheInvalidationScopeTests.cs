namespace Autheris.Tests.Unit.Cache;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Cache;
using Autheris.Infrastructure.Messaging;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using CountingEpochService = Autheris.Tests.Unit.Cache.ConsentCacheLoadSnapshotTests.CountingEpochService;
using FakeRedisState = Autheris.Tests.Unit.Security.Issue1097CacheInvalidationSecurityTests.FakeRedisState;

/// <summary>
/// #1553: consent invalidation touches only consent entries, needs no per-table epoch bumps (the generations cover L1 and L2), and
/// runs once per governance event and node.
/// </summary>
[Trait("Category", "Security")]
public sealed class ConsentCacheInvalidationScopeTests
{
    private static readonly Sid User = new("S-1-5-21-1553-2-2-1001");
    private static readonly TableIdentifier Orders = new("prod", "sales", "orders");

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidateAll_KeepsUnrelatedSharedCacheEntries()
    {
        using var shared = new MemoryCache(new MemoryCacheOptions());
        shared.Set("odata:csdl", "document");
        using var cache = new ConsentCacheService(shared, new CountingEpochService(), new InProcessChannelEventBus());

        await cache.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        cache.InvalidateAll();

        (await cache.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
        shared.TryGetValue("odata:csdl", out _).ShouldBeTrue("consent invalidation must not clear entries it does not own");

        await cache.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        await cache.ClearL1CacheAsync();

        (await cache.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
        shared.TryGetValue("odata:csdl", out _).ShouldBeTrue();
        shared.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidateAll_MakesNoEpochBumps_AndRejectsL1AndL2()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        var epochs = new CountingEpochService();
        using var node = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var peer = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);

        await node.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10));

        node.InvalidateAll();

        epochs.Invalidations.ShouldBe(0, "invalidation moves the generation, not the epochs of every tracked table");
        (await node.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
        (await peer.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OneNotifierEvent_InvalidatesConsentCacheOncePerNode()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        using var node = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, new CountingEpochService(), clock);
        using var notifier = new RedisGovernanceChangeChannel(timeProvider: clock);
        using var hosted = new GovernanceCacheInvalidationHostedService(notifier, [node]);
        await hosted.StartAsync(CancellationToken.None);

        await node.SetCachedDecisionAsync(User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        await notifier.NotifyAsync(new GovernanceChangeEvent(1, null, clock.GetUtcNow()));

        // Every InvalidateAll run increments the cluster generation once.
        redis.HashValue("t1097:consent:v2:gen", "*").ShouldBe(1);
        (await node.GetCachedDecisionAsync(User, Orders)).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ConsentCacheService_HasNoOwnGovernanceSubscription()
    {
        typeof(ConsentCacheService).GetConstructors()
            .SelectMany(c => c.GetParameters())
            .ShouldNotContain(p => p.ParameterType == typeof(IGovernanceChangeNotifier));
    }

    private static TableAccessDecision Allowed() =>
        TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
}
