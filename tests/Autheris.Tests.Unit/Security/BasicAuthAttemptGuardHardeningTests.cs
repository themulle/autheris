namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Security;
using Autheris.Domain.Options;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class BasicAuthAttemptGuardHardeningTests
{
    [Fact]
    public async Task ConfigureSharedMarker_WhenResolverThrows_ResetsResolvedFlagAndRecovers()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var options = new BasicAuthOptions { MarkerKeyRef = "kv://marker", SuccessCacheSeconds = 60 };
        var guard = new BasicAuthAttemptGuard(options, TimeProvider.System, cache);

        var attempts = 0;
        guard.ConfigureSharedMarker(_ =>
        {
            attempts++;
            throw new InvalidOperationException("transient vault outage");
        });

        // Second call must retry because the first failed with a transient exception.
        guard.ConfigureSharedMarker(_ => Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef"));

        await guard.CacheSharedSuccessAsync("Basic dXNlcjpwYXNz", "v1", "alice");
        var hit = await guard.TryGetSharedSuccessAsync("Basic dXNlcjpwYXNz", "v1");

        attempts.ShouldBe(1);
        hit.ShouldBe("alice");
    }

    private static readonly DateTimeOffset Start = new(2030, 5, 1, 12, 0, 0, TimeSpan.Zero);

    private static (BasicAuthAttemptGuard Guard, FakeTimeProvider Clock) CreateGuard(int failureWindowSeconds = 600)
    {
        var clock = new FakeTimeProvider(Start);
        var options = new BasicAuthOptions { MaxFailedAttempts = 5, FailureWindowSeconds = failureWindowSeconds };
        return (new BasicAuthAttemptGuard(options, clock), clock);
    }

    private static string Key(string user, string ip) => BasicAuthAttemptGuard.BuildAttemptKey(user, ip);

    [Fact]
    public async Task RecordFailureAsync_WhenTableIsFullOfUnlockedEntries_KeepsTrackingNewKeysAndLocksThemOut()
    {
        var (guard, clock) = CreateGuard();
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"filler-{i}", "10.0.0.1"));
        }

        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        clock.Advance(TimeSpan.FromSeconds(1));
        var target = Key("victim", "203.0.113.7");
        for (var i = 0; i < 5; i++)
        {
            await guard.RecordFailureAsync(target);
        }

        (await guard.IsLockedOutAsync(target)).ShouldBeTrue();
        guard.TrackedFailureCount.ShouldBeLessThanOrEqualTo(BasicAuthAttemptGuard.MaxTrackedEntries);
    }

    [Fact]
    public async Task RecordFailureAsync_WhenTableIsFull_EvictsTheLeastRecentlyFailedUnlockedEntriesFirst()
    {
        var (guard, clock) = CreateGuard();
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"filler-{i}", "10.0.0.1"));
            if (i == BasicAuthAttemptGuard.EvictionBatch - 1)
            {
                clock.Advance(TimeSpan.FromSeconds(1));
            }
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        await guard.RecordFailureAsync(Key("newcomer", "203.0.113.8"));

        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries - BasicAuthAttemptGuard.EvictionBatch + 1);

        // The oldest batch is gone: a further failure starts a fresh count, so four more do not lock the key out yet.
        for (var i = 0; i < 4; i++)
        {
            await guard.RecordFailureAsync(Key("filler-0", "10.0.0.1"));
        }

        (await guard.IsLockedOutAsync(Key("filler-0", "10.0.0.1"))).ShouldBeFalse();

        // A newer entry kept its count: four more failures reach the limit of five.
        for (var i = 0; i < 4; i++)
        {
            await guard.RecordFailureAsync(Key($"filler-{BasicAuthAttemptGuard.MaxTrackedEntries - 1}", "10.0.0.1"));
        }

        (await guard.IsLockedOutAsync(Key($"filler-{BasicAuthAttemptGuard.MaxTrackedEntries - 1}", "10.0.0.1"))).ShouldBeTrue();
    }

    [Fact]
    public async Task RecordFailureAsync_UnderTablePressure_NeverEvictsActiveLockouts()
    {
        var (guard, clock) = CreateGuard();
        var locked = BasicAuthAttemptGuard.MaxTrackedEntries / 2;
        for (var i = 0; i < locked; i++)
        {
            await guard.RecordFailureAsync(Key($"locked-{i}", "10.0.0.1"), maxAttempts: 1);
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = locked; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"open-{i}", "10.0.0.2"));
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 3 * BasicAuthAttemptGuard.EvictionBatch; i++)
        {
            await guard.RecordFailureAsync(Key($"spray-{i}", "10.0.0.3"));
        }

        guard.TrackedFailureCount.ShouldBeLessThanOrEqualTo(BasicAuthAttemptGuard.MaxTrackedEntries);
        for (var i = 0; i < locked; i++)
        {
            (await guard.IsLockedOutAsync(Key($"locked-{i}", "10.0.0.1"))).ShouldBeTrue();
        }
    }

    [Fact]
    public async Task IsLockedOutAsync_WhenTableIsFullOfActiveLockouts_FailsClosedForNewKeys()
    {
        var (guard, clock) = CreateGuard(failureWindowSeconds: 60);
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"locked-{i}", "10.0.0.1"), maxAttempts: 1);
        }

        var fresh = Key("victim", "198.51.100.9");
        clock.Advance(TimeSpan.FromSeconds(1));
        await guard.RecordFailureAsync(fresh);

        (await guard.IsLockedOutAsync(fresh)).ShouldBeTrue();
        (await guard.IsLockedOutAsync(Key("another", "198.51.100.10"))).ShouldBeTrue();
        (await guard.IsLockedOutAsync(Key("locked-0", "10.0.0.1"))).ShouldBeTrue();
        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // Once the lockouts have expired, the next new key is tracked again and the table is purged.
        clock.Advance(TimeSpan.FromSeconds(61));
        await guard.RecordFailureAsync(fresh);

        guard.TrackedFailureCount.ShouldBe(1);
        (await guard.IsLockedOutAsync(fresh)).ShouldBeFalse();
    }

    [Fact]
    public async Task IsLockedOutAsync_WhenTableIsFullOfLockouts_AndDistributedStoreIsHealthy_ReliesOnTheDistributedStore()
    {
        var clock = new FakeTimeProvider(Start);
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var guard = new BasicAuthAttemptGuard(new BasicAuthOptions { MaxFailedAttempts = 5, FailureWindowSeconds = 60 }, clock, cache);
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"locked-{i}", "10.0.0.1"), maxAttempts: 1);
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        var fresh = Key("victim", "198.51.100.9");
        await guard.RecordFailureAsync(fresh);

        // Not tracked locally, but the distributed store answered: no fail-closed denial for an innocent new key.
        (await guard.IsLockedOutAsync(fresh)).ShouldBeFalse();
        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // The distributed store keeps counting the untracked key and locks it out at the limit.
        for (var i = 0; i < 4; i++)
        {
            await guard.RecordFailureAsync(fresh);
        }

        (await guard.IsLockedOutAsync(fresh)).ShouldBeTrue();
        (await guard.IsLockedOutAsync(Key("locked-0", "10.0.0.1"))).ShouldBeTrue();
    }

    [Fact]
    public async Task IsLockedOutAsync_WhenTableIsFullOfLockouts_AndDistributedStoreFails_FailsClosedForNewKeys()
    {
        var clock = new FakeTimeProvider(Start);
        var guard = new BasicAuthAttemptGuard(new BasicAuthOptions { MaxFailedAttempts = 5, FailureWindowSeconds = 60 }, clock, new UnavailableCache());
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"locked-{i}", "10.0.0.1"), maxAttempts: 1);
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        var fresh = Key("victim", "198.51.100.9");
        await guard.RecordFailureAsync(fresh);

        (await guard.IsLockedOutAsync(fresh)).ShouldBeTrue();
    }

    [Fact]
    public async Task RecordFailureAsync_WhenNoRoomCanBeMade_BacksOffTheEvictionScan()
    {
        var (guard, clock) = CreateGuard(failureWindowSeconds: 60);
        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(Key($"locked-{i}", "10.0.0.1"), maxAttempts: 1);
        }

        clock.Advance(TimeSpan.FromSeconds(1));
        await guard.RecordFailureAsync(Key("first", "198.51.100.1"));

        // One lockout ends by success; within the back-off the freed slot is reused, but no further scan runs.
        await guard.RecordSuccessAsync(Key("locked-0", "10.0.0.1"));
        await guard.RecordFailureAsync(Key("second", "198.51.100.2"));
        await guard.RecordFailureAsync(Key("third", "198.51.100.3"));

        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);
        (await guard.IsLockedOutAsync(Key("second", "198.51.100.2"))).ShouldBeFalse();
        (await guard.IsLockedOutAsync(Key("third", "198.51.100.3"))).ShouldBeTrue();

        // After the back-off the scan runs again and evicts the only unlocked entry; the evicted key then fails closed.
        clock.Advance(BasicAuthAttemptGuard.EvictionScanBackoff);
        await guard.RecordFailureAsync(Key("third", "198.51.100.3"));
        (await guard.IsLockedOutAsync(Key("third", "198.51.100.3"))).ShouldBeFalse();
        (await guard.IsLockedOutAsync(Key("second", "198.51.100.2"))).ShouldBeTrue();
        (await guard.IsLockedOutAsync(Key("locked-1", "10.0.0.1"))).ShouldBeTrue();
        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);
    }

    [Fact]
    public async Task DistributedCacheOperations_WhenCancelled_PropagateOperationCanceledException()
    {
        var cache = Substitute.For<IDistributedCache>();
        cache.GetAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<byte[]?>(_ => throw new OperationCanceledException());
        cache.SetAsync(Arg.Any<string>(), Arg.Any<byte[]>(), Arg.Any<DistributedCacheEntryOptions>(), Arg.Any<CancellationToken>())
            .Returns(_ => throw new OperationCanceledException());
        cache.RemoveAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(_ => throw new OperationCanceledException());

        var options = new BasicAuthOptions { MarkerKeyRef = "kv://marker", SuccessCacheSeconds = 60 };
        var guard = new BasicAuthAttemptGuard(options, TimeProvider.System, cache);
        guard.ConfigureSharedMarker(_ => new byte[32]);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Should.ThrowAsync<OperationCanceledException>(async () => await guard.IsLockedOutAsync("user|1.2.3.4", cts.Token));
        await Should.ThrowAsync<OperationCanceledException>(async () => await guard.RecordFailureAsync("user|1.2.3.4", ct: cts.Token));
        await Should.ThrowAsync<OperationCanceledException>(async () => await guard.RecordSuccessAsync("user|1.2.3.4", cts.Token));
        await Should.ThrowAsync<OperationCanceledException>(async () => await guard.TryGetSharedSuccessAsync("Basic abc", "v1", cts.Token));
        await Should.ThrowAsync<OperationCanceledException>(async () => await guard.CacheSharedSuccessAsync("Basic abc", "v1", "alice", cts.Token));
    }

    /// <summary>A distributed cache whose every call fails, like an unreachable cache server.</summary>
    private sealed class UnavailableCache : IDistributedCache
    {
        public byte[]? Get(string key) => throw new InvalidOperationException("cache unavailable");
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache unavailable");
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw new InvalidOperationException("cache unavailable");
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => throw new InvalidOperationException("cache unavailable");
        public void Refresh(string key) => throw new InvalidOperationException("cache unavailable");
        public Task RefreshAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache unavailable");
        public void Remove(string key) => throw new InvalidOperationException("cache unavailable");
        public Task RemoveAsync(string key, CancellationToken token = default) => throw new InvalidOperationException("cache unavailable");
    }
}
