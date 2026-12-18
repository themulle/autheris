namespace Autheris.Tests.Unit.Streaming;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.State;
using Autheris.Application.Streaming.Crypto;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class CdcStreamTailHubAndMcpSessionRaceTests
{
    [Fact]
    public async Task CdcStreamTailHub_AttachRacingWithDispose_NeverLeaksSignalSubscription()
    {
        var store = Substitute.For<ICdcStreamStore>();
        store.GetStreamAsync(Arg.Any<CdcStreamId>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<CdcStreamDescriptor?>(null));

        var crypto = Substitute.For<ICdcStreamCrypto>();
        var signal = new CountingCdcStreamSignal();
        var monitor = Substitute.For<IOptionsMonitor<GatewayOptions>>();
        monitor.CurrentValue.Returns(new GatewayOptions());

        for (var iteration = 0; iteration < 50; iteration++)
        {
            var hub = new CdcStreamTailHub(store, crypto, signal, monitor, NullLogger<CdcStreamTailHub>.Instance);
            using var gate = new ManualResetEventSlim(false);

            var attachTask = Task.Run(async () =>
            {
                gate.Wait();
                try
                {
                    await foreach (var _ in hub.AttachAsync(new CdcStreamId("0123456789abcdef0123456789abcdef"), null, CancellationToken.None))
                    {
                    }
                }
                catch (ObjectDisposedException)
                {
                }
            });

            var disposeTask = Task.Run(async () =>
            {
                gate.Wait();
                await hub.DisposeAsync();
            });

            gate.Set();
            await Task.WhenAll(attachTask, disposeTask);

            signal.ActiveSubscriptions.ShouldBe(0, $"Leaked signal subscription on iteration {iteration}");
        }
    }

    [Fact]
    public async Task McpSessionStore_ConcurrentRegisterSseSender_DisposesReplacedSubscriptions()
    {
        var subscriptions = new List<TrackingDisposable>();
        var state = Substitute.For<IDistributedClusterStateProvider>();
        state.SubscribeAsync(
                Arg.Any<string>(),
                Arg.Any<Func<McpSsePayload, ValueTask>>(),
                Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                var sub = new TrackingDisposable();
                lock (subscriptions)
                {
                    subscriptions.Add(sub);
                }

                return sub;
            });

        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance, state);
        var session = store.CreateSession("sp", "S-1-5-21-USER");

        const int workers = 20;
        using var gate = new ManualResetEventSlim(false);
        var tasks = Enumerable.Range(0, workers).Select(_ => Task.Run(() =>
        {
            gate.Wait();
            store.RegisterSseSender(session.SessionId, (_, _) => Task.CompletedTask);
        })).ToArray();

        gate.Set();
        await Task.WhenAll(tasks);

        store.SseSubscriptionCount.ShouldBe(1);
        store.RemoveSession(session.SessionId).ShouldBeTrue();
        store.SseSubscriptionCount.ShouldBe(0);

        await WaitHelper.WaitUntil(
            () => subscriptions.All(s => s.DisposeCount == 1),
            TimeSpan.FromSeconds(5),
            "Not all replaced SSE subscriptions were disposed");

        subscriptions.Count.ShouldBe(workers);
        subscriptions.ShouldAllBe(s => s.DisposeCount == 1);
    }

    [Fact]
    public async Task McpSessionStore_RegisterSseSender_WhenSessionRemovedConcurrently_DoesNotLeakSubscription()
    {
        var createdSub = new TrackingDisposable();
        var subscribedEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowSubscribeReturn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var state = Substitute.For<IDistributedClusterStateProvider>();
        state.SubscribeAsync(
                Arg.Any<string>(),
                Arg.Any<Func<McpSsePayload, ValueTask>>(),
                Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                subscribedEntered.TrySetResult();
                allowSubscribeReturn.Task.GetAwaiter().GetResult();
                return createdSub;
            });

        var store = new McpSessionStore(NullLogger<McpSessionStore>.Instance, state);
        var session = store.CreateSession("sp", "S-1-5-21-USER");

        var registerTask = Task.Run(() => store.RegisterSseSender(session.SessionId, (_, _) => Task.CompletedTask));
        await subscribedEntered.Task;

        store.RemoveSession(session.SessionId).ShouldBeTrue();
        allowSubscribeReturn.TrySetResult();
        await registerTask;

        store.SseSubscriptionCount.ShouldBe(0);
        await WaitHelper.WaitUntil(
            () => createdSub.DisposeCount == 1,
            TimeSpan.FromSeconds(5),
            "Concurrently created SSE subscription was leaked after RemoveSession");
    }

    private sealed class CountingCdcStreamSignal : ICdcStreamSignal
    {
        private int _active;
        public int ActiveSubscriptions => Volatile.Read(ref _active);

        public ValueTask NotifyAdvancedAsync(CdcStreamId id, long headOffset, CancellationToken ct = default) => ValueTask.CompletedTask;

        public IAsyncDisposable Subscribe(Func<CdcStreamId, long, ValueTask> onAdvanced)
        {
            Interlocked.Increment(ref _active);
            return new Sub(this);
        }

        private sealed class Sub(CountingCdcStreamSignal owner) : IAsyncDisposable
        {
            private int _disposed;

            public ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    Interlocked.Decrement(ref owner._active);
                }

                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class TrackingDisposable : IAsyncDisposable
    {
        private int _disposeCount;
        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            return ValueTask.CompletedTask;
        }
    }
}
