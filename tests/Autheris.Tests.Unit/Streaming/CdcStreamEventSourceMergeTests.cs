using System.Runtime.CompilerServices;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Streaming;

public sealed class CdcStreamEventSourceMergeTests
{
    private sealed class StubTailHub : ICdcStreamTailHub
    {
        public Func<CdcStreamId, long?, CancellationToken, IAsyncEnumerable<CdcStreamDelivery>> OnAttach { get; init; } =
            (_, _, _) => Empty();

        public IAsyncEnumerable<CdcStreamDelivery> AttachAsync(CdcStreamId id, long? afterSequence, CancellationToken ct) =>
            OnAttach(id, afterSequence, ct);

        private static async IAsyncEnumerable<CdcStreamDelivery> Empty()
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private static CdcEvent CreateEvent(string id) =>
        new(
            id,
            new TableIdentifier("sales", "dbo", "orders"),
            CdcOperation.Insert,
            Before: null,
            After: new Dictionary<string, object?> { ["id"] = id },
            Timestamp: DateTimeOffset.UtcNow);

    [Fact]
    public async Task MergeAsync_EarlyBreak_CancelsAndAwaitsAllPumpsCleanly()
    {
        var channelPumpCompleted = false;
        var streamPumpCompleted = false;
        var streamId = CdcStreamId.New();

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async IAsyncEnumerable<CdcEvent> ChannelEvents([EnumeratorCancellation] CancellationToken ct)
        {
            try
            {
                yield return CreateEvent("1");
                yield return CreateEvent("2");
                using var reg = ct.Register(() => ready.TrySetCanceled(ct));
                await ready.Task;
            }
            finally
            {
                channelPumpCompleted = true;
            }
        }

        async IAsyncEnumerable<CdcStreamDelivery> StreamDeliveries(
            CdcStreamId _, long? __, [EnumeratorCancellation] CancellationToken ct)
        {
            try
            {
                var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var reg = ct.Register(() => gate.TrySetCanceled(ct));
                await gate.Task;
                yield break;
            }
            finally
            {
                streamPumpCompleted = true;
            }
        }

        var hub = new StubTailHub { OnAttach = StreamDeliveries };
        var seen = 0;
        await foreach (var _ in CdcStreamEventSource.MergeAsync(ChannelEvents(CancellationToken.None), [streamId], hub, 4, CancellationToken.None))
        {
            seen++;
            break;
        }

        seen.ShouldBe(1);
        channelPumpCompleted.ShouldBeTrue();
        streamPumpCompleted.ShouldBeTrue();
    }

    [Fact]
    public async Task MergeAsync_FaultingPump_SurfacesFaultAndAwaitsAllPumpsCleanly()
    {
        var otherPumpCompleted = false;
        var streamId = CdcStreamId.New();

        async IAsyncEnumerable<CdcEvent> ChannelEvents([EnumeratorCancellation] CancellationToken ct)
        {
            await Task.Yield();
            throw new InvalidOperationException("channel boom");
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }

        async IAsyncEnumerable<CdcStreamDelivery> StreamDeliveries(
            CdcStreamId _, long? __, [EnumeratorCancellation] CancellationToken ct)
        {
            try
            {
                var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var reg = ct.Register(() => gate.TrySetCanceled(ct));
                await gate.Task;
                yield break;
            }
            finally
            {
                otherPumpCompleted = true;
            }
        }

        var hub = new StubTailHub { OnAttach = StreamDeliveries };
        await Should.ThrowAsync<InvalidOperationException>(async () =>
        {
            await foreach (var _ in CdcStreamEventSource.MergeAsync(ChannelEvents(CancellationToken.None), [streamId], hub, 4, CancellationToken.None))
            {
            }
        });

        otherPumpCompleted.ShouldBeTrue();
    }
}
