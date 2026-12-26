namespace Autheris.Tests.Unit.Events;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events;
using Autheris.Domain.Events;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class InMemoryGatewayEventBusQueueTests
{
    private static InMemoryGatewayEventBus NewBus(int capacity = 1024, TimeSpan? timeout = null) =>
        new(NullLogger<InMemoryGatewayEventBus>.Instance, new EventBusOptions { SubscriberQueueCapacity = capacity }, timeout);

    private static AccessPlanCreatedEvent Ev(string id) =>
        new(id, "plan", "sales.orders", "admin", 1, DateTimeOffset.UtcNow);

    [Fact]
    public async Task PublishAsync_WithHangingHandler_ReturnsImmediately()
    {
        using var bus = NewBus(timeout: TimeSpan.FromSeconds(30));
        using var sub = bus.Subscribe<AccessPlanCreatedEvent>((_, _) => new TaskCompletionSource().Task);

        // The handler never completes and the bus timeout is 30 s: publish only returns promptly if it does not await the handler.
        await bus.PublishAsync(Ev("e1")).WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task SlowHandler_DoesNotDelayOtherHandlers()
    {
        using var bus = NewBus(timeout: TimeSpan.FromSeconds(30));
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var fastDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var slow = bus.Subscribe<AccessPlanCreatedEvent>((_, _) => release.Task);
        using var fast = bus.Subscribe<AccessPlanCreatedEvent>((_, _) =>
        {
            fastDone.TrySetResult();
            return Task.CompletedTask;
        });

        await bus.PublishAsync(Ev("e1"));

        await fastDone.Task.WaitAsync(TimeSpan.FromSeconds(30));
        release.SetResult();
    }

    [Fact]
    public async Task CancelledPublisherToken_StillDeliversEvent()
    {
        using var bus = NewBus();
        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var sub = bus.Subscribe<AccessPlanCreatedEvent>((ev, _) =>
        {
            received.TrySetResult(ev.EventId);
            return Task.CompletedTask;
        });
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await bus.PublishAsync(Ev("e-cancel"), cts.Token);

        (await received.Task.WaitAsync(TimeSpan.FromSeconds(30))).ShouldBe("e-cancel");
    }

    [Fact]
    public async Task FullQueue_DropsOldest_AndKeepsNewest()
    {
        using var bus = NewBus(capacity: 2, timeout: TimeSpan.FromSeconds(30));
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var seen = new List<string>();
        using var sub = bus.Subscribe<AccessPlanCreatedEvent>(async (ev, _) =>
        {
            lock (seen)
            {
                seen.Add(ev.EventId);
            }

            started.TrySetResult();
            await gate.Task;
        });

        await bus.PublishAsync(Ev("e1"));
        await started.Task.WaitAsync(TimeSpan.FromSeconds(30)); // e1 is in-flight; queue is empty
        for (var i = 2; i <= 5; i++)
        {
            await bus.PublishAsync(Ev($"e{i}"));
        }

        gate.SetResult();
        await bus.DrainAsync();

        lock (seen)
        {
            seen.ShouldBe(["e1", "e4", "e5"]);
        }
    }

    [Fact]
    public async Task Subscribe_Unsubscribe_UpdatesCachedHandlerArray()
    {
        using var bus = NewBus();
        var count = 0;
        await bus.PublishAsync(Ev("warm-cache"));

        var token = bus.Subscribe<AccessPlanCreatedEvent>((_, _) =>
        {
            Interlocked.Increment(ref count);
            return Task.CompletedTask;
        });
        await bus.PublishAsync(Ev("e1"));
        await bus.DrainAsync();
        count.ShouldBe(1);

        token.Dispose();
        await bus.PublishAsync(Ev("e2"));
        await bus.DrainAsync();
        count.ShouldBe(1);
    }

    [Fact]
    public async Task Inline_Mode_AwaitsHandlers()
    {
        using var bus = new InMemoryGatewayEventBus(
            NullLogger<InMemoryGatewayEventBus>.Instance,
            new EventBusOptions { DeliveryMode = EventBusDeliveryMode.Inline });
        var ran = false;
        using var sub = bus.Subscribe<AccessPlanCreatedEvent>((_, _) =>
        {
            ran = true;
            return Task.CompletedTask;
        });

        await bus.PublishAsync(Ev("e1"));

        ran.ShouldBeTrue();
    }

    [Fact]
    public async Task HandlerTimeout_DoesNotBlockSubsequentEventsOfSameSubscriber()
    {
        using var bus = NewBus(timeout: TimeSpan.FromMilliseconds(100));
        var first = true;
        var second = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var sub = bus.Subscribe<AccessPlanCreatedEvent>((ev, _) =>
        {
            if (first)
            {
                first = false;
                return new TaskCompletionSource().Task;
            }

            second.TrySetResult();
            return Task.CompletedTask;
        });

        await bus.PublishAsync(Ev("e1"));
        await bus.PublishAsync(Ev("e2"));

        await second.Task.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task ConcurrentPublishAndUnsubscribe_NeverLeavesPendingOrStallsDrain()
    {
        for (int round = 0; round < 300; round++)
        {
            using var bus = NewBus(capacity: 4, timeout: TimeSpan.FromSeconds(5));
            var sub = bus.Subscribe<AccessPlanCreatedEvent>((_, _) => Task.CompletedTask);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var pubTask = Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                for (int i = 0; i < 8; i++)
                {
                    await bus.PublishAsync(Ev($"r{round}-e{i}")).ConfigureAwait(false);
                }
            });

            var unsubTask = Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                sub.Dispose();
            });

            start.SetResult();
            await Task.WhenAll(pubTask, unsubTask).WaitAsync(TimeSpan.FromSeconds(30));

            using var drainCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            await bus.DrainAsync(drainCts.Token);
        }
    }

    [Fact]
    public async Task Unsubscribe_WithBlockedHandlerAndQueuedItems_DrainCompletesPromptly()
    {
        using var bus = NewBus(capacity: 8, timeout: TimeSpan.FromSeconds(30));
        var handlerStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var neverCompletes = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var sub = bus.Subscribe<AccessPlanCreatedEvent>((_, _) =>
        {
            handlerStarted.TrySetResult();
            return neverCompletes.Task;
        });

        await bus.PublishAsync(Ev("e1"));
        await handlerStarted.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await bus.PublishAsync(Ev("e2"));
        await bus.PublishAsync(Ev("e3"));

        sub.Dispose();

        // below the 30 s after which the bus itself gives the blocked handler up
        using var drainCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await bus.DrainAsync(drainCts.Token);
    }
}
