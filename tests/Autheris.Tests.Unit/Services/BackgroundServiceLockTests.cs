#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
namespace Autheris.Tests.Unit.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Models;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Catalog.OpenMetadata;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Grants;
using Autheris.Application.State;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Streaming.Producers;
using Autheris.Extensions.DataCatalog;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class BackgroundServiceLockTests
{
    private sealed class DummyLease : IDistributedLease
    {
        private readonly CancellationTokenSource _lost = new();

        public bool Disposed { get; private set; }

        public string ResourceKey => "dummy";

        public long Token => 7;

        public CancellationToken LeaseLost => _lost.Token;

        public DateTimeOffset LastConfirmedAt => DateTimeOffset.UtcNow;

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class DummyLockLease : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class CallCounter
    {
        public int Count;

        public void Hit() => Interlocked.Increment(ref Count);
    }

    private static IDistributedClusterStateProvider ClusterState(string keyFragment, bool acquired, CallCounter attempts)
        => new StubClusterStateProvider
        {
            OnTryAcquireLease = (key, _, _) =>
            {
                if (!key.Contains(keyFragment, StringComparison.Ordinal))
                {
                    return new ValueTask<IDistributedLease?>((IDistributedLease?)null);
                }

                attempts.Hit();
                return new ValueTask<IDistributedLease?>(acquired ? new DummyLease() : null);
            },
        };

    /// <summary>
    /// Runs the service and advances the fake clock one second at a time, but only while the service is parked on a
    /// fake timer, until <paramref name="done"/> holds. No wall-clock sleeps: progress is the only exit condition.
    /// </summary>
    private static async Task RunUntilAsync(BackgroundService service, TrackingTimeProvider time, Func<bool> done, string because)
    {
        await service.StartAsync(CancellationToken.None);
        try
        {
            for (var i = 0; !done(); i++)
            {
                i.ShouldBeLessThan(10_000, because);
                await WaitHelper.WaitUntil(() => done() || time.PendingTimers > 0, WaitHelper.HangGuard, because);
                if (!done())
                {
                    time.Advance(TimeSpan.FromSeconds(1));
                }
            }
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    internal static IHostEnvironment DevelopmentEnvironment()
    {
        IHostEnvironment env = new TestHostEnvironment("Development");
        return env;
    }

    private static IOptionsMonitor<GatewayOptions> Monitor(GatewayOptions options) => new StaticOptionsMonitor<GatewayOptions>(options);

    private static (OpenMetadataSyncBackgroundService Service, IOpenMetadataSyncService Sync, CallCounter Syncs) CreateOpenMetadata(
        IDistributedClusterStateProvider clusterState, FakeTimeProvider time)
    {
        var syncService = Substitute.For<IOpenMetadataSyncService>();
        syncService.SyncPermissionsAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new OpenMetadataSyncResult(0, 0, 0, Array.Empty<TableIdentifier>(), Array.Empty<string>(), true)));
        var syncs = new CallCounter();
        syncService.When(x => x.SyncPermissionsAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())).Do(_ => syncs.Hit());
        var services = new ServiceCollection();
        services.AddSingleton(syncService);
        services.AddScoped<OpenMetadataSyncJob>();
        services.AddLogging();
        var sp = services.BuildServiceProvider();
        var options = new GatewayOptions { OpenMetadata = new OpenMetadataOptions { Enabled = true, SyncIntervalMinutes = 1 } };
        var service = new OpenMetadataSyncBackgroundService(
            sp.GetRequiredService<IServiceScopeFactory>(),
            Monitor(options),
            clusterState,
            NullLogger<OpenMetadataSyncBackgroundService>.Instance,
            time);
        return (service, syncService, syncs);
    }

    [Fact]
    public async Task OpenMetadataSyncBackgroundService_WhenLockAcquired_ExecutesSync()
    {
        var time = new TrackingTimeProvider();
        var attempts = new CallCounter();
        var (service, sync, syncs) = CreateOpenMetadata(ClusterState("openmetadata:sync", acquired: true, attempts), time);

        await RunUntilAsync(service, time, () => Volatile.Read(ref syncs.Count) >= 1, "sync must run once the lock is acquired");

        await sync.Received().SyncPermissionsAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task OpenMetadataSyncBackgroundService_WhenLockBusy_SkipsSync()
    {
        var time = new TrackingTimeProvider();
        var attempts = new CallCounter();
        var (service, sync, syncs) = CreateOpenMetadata(ClusterState("openmetadata:sync", acquired: false, attempts), time);

        await RunUntilAsync(service, time, () => Volatile.Read(ref attempts.Count) >= 2, "two attempts prove the skip branch of the first cycle completed");

        await sync.DidNotReceive().SyncPermissionsAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>());
    }

    private static (DataCatalogSyncBackgroundService Service, IDataCatalogSyncService Sync, CallCounter Syncs) CreateDataCatalog(
        IDistributedClusterStateProvider clusterState, FakeTimeProvider time)
    {
        var syncService = Substitute.For<IDataCatalogSyncService>();
        syncService.SyncCatalogAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(new CatalogSyncResult(0, 0, 0, 0, Array.Empty<TableIdentifier>(), Array.Empty<string>(), true)));
        var syncs = new CallCounter();
        syncService.When(x => x.SyncCatalogAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())).Do(_ => syncs.Hit());
        var services = new ServiceCollection();
        services.AddSingleton(syncService);
        services.AddScoped<DataCatalogSyncJob>();
        services.AddLogging();
        var sp = services.BuildServiceProvider();
        var options = new GatewayOptions { Catalog = new DataCatalogOptions { Enabled = true, SyncIntervalMinutes = 1 } };
        var service = new DataCatalogSyncBackgroundService(
            sp.GetRequiredService<IServiceScopeFactory>(),
            Monitor(options),
            clusterState,
            NullLogger<DataCatalogSyncBackgroundService>.Instance,
            time);
        return (service, syncService, syncs);
    }

    [Fact]
    public async Task DataCatalogSyncBackgroundService_WhenLockAcquired_ExecutesSync()
    {
        var time = new TrackingTimeProvider();
        var attempts = new CallCounter();
        var (service, sync, syncs) = CreateDataCatalog(ClusterState("datacatalog:sync", acquired: true, attempts), time);

        await RunUntilAsync(service, time, () => Volatile.Read(ref syncs.Count) >= 1, "sync must run once the lock is acquired");

        await sync.Received().SyncCatalogAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DataCatalogSyncBackgroundService_WhenLockBusy_SkipsSync()
    {
        var time = new TrackingTimeProvider();
        var attempts = new CallCounter();
        var (service, sync, syncs) = CreateDataCatalog(ClusterState("datacatalog:sync", acquired: false, attempts), time);

        await RunUntilAsync(service, time, () => Volatile.Read(ref attempts.Count) >= 2, "two attempts prove the skip branch of the first cycle completed");

        await sync.DidNotReceive().SyncCatalogAsync(Arg.Any<bool>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task GrantExpiryHostedService_WhenLockBusy_SkipsSweep()
    {
        // Arrange
        var expiryStore = Substitute.For<IGrantExpiryStore>();
        var workflowRouter = Substitute.For<IConsentWorkflowRouter>();

        var time = new TrackingTimeProvider();
        var attempts = new CallCounter();
        var clusterState = new StubClusterStateProvider
        {
            OnTryAcquireLock = (key, _, _) =>
            {
                if (key.Contains("grant-expiry:scan", StringComparison.Ordinal))
                {
                    attempts.Hit();
                }

                return new ValueTask<IAsyncDisposable?>((IAsyncDisposable?)null);
            },
        };

        var service = new GrantExpiryHostedService(
            expiryStore,
            workflowRouter,
            NullLogger<GrantExpiryHostedService>.Instance,
            clusterState,
            time,
            TimeSpan.FromMilliseconds(50));

        // Act: advance the fake clock past several intervals
        await RunUntilAsync(service, time, () => Volatile.Read(ref attempts.Count) >= 2, "two attempts prove the skip branch of the first sweep completed");

        // Assert: the service cycled (lock attempted) yet never scanned without the lock
        attempts.Count.ShouldBeGreaterThanOrEqualTo(2);
        await expiryStore.DidNotReceive().GetGrantsWithPendingReminderAsync(Arg.Any<DateTimeOffset>(), Arg.Any<DateTimeOffset>(), Arg.Any<int>(), Arg.Any<GrantExpirySweepCursor?>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }
}
