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

    [Fact]
    public async Task RecordFailureAsync_WhenAtMaxTrackedEntries_CapsLiveEntriesAndPurgesAfterWindow()
    {
        var start = new DateTimeOffset(2030, 5, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var options = new BasicAuthOptions { MaxFailedAttempts = 5, FailureWindowSeconds = 60 };
        var guard = new BasicAuthAttemptGuard(options, clock);

        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey($"user-{i}", "10.0.0.1"));
        }

        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // Spraying additional new keys while all existing entries are live must not exceed MaxTrackedEntries.
        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 100; i++)
        {
            await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey($"spray-{i}", "10.0.0.2"));
        }

        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // Advance past both the failure window (60s) and purge throttle interval (5s): expired entries are purged.
        clock.Advance(TimeSpan.FromSeconds(65));
        await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey("fresh-user", "10.0.0.3"));

        guard.TrackedFailureCount.ShouldBeLessThan(100);
        guard.TrackedFailureCount.ShouldBe(1);
    }

    [Fact]
    public async Task RecordFailureAsync_ThrottlesPurgeWithinMinimumInterval()
    {
        var start = new DateTimeOffset(2030, 5, 1, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var options = new BasicAuthOptions { MaxFailedAttempts = 5, FailureWindowSeconds = 2 };
        var guard = new BasicAuthAttemptGuard(options, clock);

        for (var i = 0; i < BasicAuthAttemptGuard.MaxTrackedEntries; i++)
        {
            await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey($"user-{i}", "10.0.0.1"));
        }

        // First call at capacity triggers PurgeExpired (at T+3s, entries expired since window is 2s, wait:
        // let's advance only 1s first so initial purge runs with nothing expired, locking the 5s throttle).
        clock.Advance(TimeSpan.FromSeconds(1));
        await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey("trigger-purge-1", "10.0.0.2"));
        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // Now entries expire at T+3s, but within 5s of T+1s, PurgeExpired is throttled so no O(N) sweep occurs.
        clock.Advance(TimeSpan.FromSeconds(2));
        await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey("during-throttle", "10.0.0.3"));
        guard.TrackedFailureCount.ShouldBe(BasicAuthAttemptGuard.MaxTrackedEntries);

        // Once 5s have elapsed since T+1s, PurgeExpired runs again and clears the expired entries.
        clock.Advance(TimeSpan.FromSeconds(4));
        await guard.RecordFailureAsync(BasicAuthAttemptGuard.BuildAttemptKey("after-throttle", "10.0.0.4"));
        guard.TrackedFailureCount.ShouldBe(1);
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
}
