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
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TenantId TenantB = new("tenant-b");
    private static readonly Sid User = new("S-1-5-21-1553-2-2-1001");
    private static readonly TableIdentifier Orders = new("prod", "sales", "orders");

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidateAll_KeepsUnrelatedSharedCacheEntries()
    {
        using var shared = new MemoryCache(new MemoryCacheOptions());
        shared.Set("odata:csdl:tenant-a", "document");
        using var cache = new ConsentCacheService(shared, new CountingEpochService(), new InProcessChannelEventBus());

        await cache.SetCachedDecisionAsync(TenantA, User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        cache.InvalidateAll();

        (await cache.GetCachedDecisionAsync(TenantA, User, Orders)).ShouldBeNull();
        shared.TryGetValue("odata:csdl:tenant-a", out _).ShouldBeTrue("consent invalidation must not clear entries it does not own");

        await cache.SetCachedDecisionAsync(TenantA, User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        await cache.ClearL1CacheAsync();

        (await cache.GetCachedDecisionAsync(TenantA, User, Orders)).ShouldBeNull();
        shared.TryGetValue("odata:csdl:tenant-a", out _).ShouldBeTrue();
        shared.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task InvalidateTenant_MakesNoEpochBumps_AndRejectsL1AndL2()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var redis = new FakeRedisState();
        var mux = redis.CreateMultiplexer();
        var epochs = new CountingEpochService();
        using var node = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);
        using var peer = Issue1097CacheInvalidationSecurityTests.CreateRedisConsentCache(mux, epochs, clock);

        await node.SetCachedDecisionAsync(TenantA, User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        await node.SetCachedDecisionAsync(TenantB, User, Orders, Allowed(), TimeSpan.FromMinutes(10));

        node.InvalidateTenant(TenantA.Value);
        node.InvalidateAll();
        await node.SetCachedDecisionAsync(TenantB, User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        node.InvalidateTenant(TenantA.Value);

        epochs.Invalidations.ShouldBe(0, "tenant and full invalidation move generations, not the epochs of every tracked table");
        (await node.GetCachedDecisionAsync(TenantA, User, Orders)).ShouldBeNull();
        (await peer.GetCachedDecisionAsync(TenantA, User, Orders)).ShouldBeNull();
        (await peer.GetCachedDecisionAsync(TenantB, User, Orders)).ShouldNotBeNull("another tenant's decision stays valid");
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

        await node.SetCachedDecisionAsync(TenantA, User, Orders, Allowed(), TimeSpan.FromMinutes(10));
        await notifier.NotifyAsync(new GovernanceChangeEvent(TenantA.Value, 1, null, clock.GetUtcNow()));

        // Every InvalidateTenant run increments the tenant's cluster generation once.
        redis.HashValue("t1097:consent:gen", TenantA.Value).ShouldBe(1);
        (await node.GetCachedDecisionAsync(TenantA, User, Orders)).ShouldBeNull();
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
