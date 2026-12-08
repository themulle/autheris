using System.Diagnostics.Metrics;
using Autheris.Application.Streaming.Interfaces;
using Autheris.Application.State;
using Autheris.Application.Streaming;
using Autheris.Application.Streaming.Crypto;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.CdcStream;

/// <summary>REQ-CDC-99 I1-C: shared tail reader / compatibility feed (D-A13). SEC-CDC99-05, -17, -18.</summary>
public sealed class CdcStreamTailHubTests : IAsyncDisposable
{
    private static readonly CdcStreamId Id = new("0123456789abcdef0123456789abcdef");
    private static readonly TableIdentifier Table = new("finance", "dbo", "invoices");
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(20);

    private readonly TrackingTimeProvider _time = new(new DateTimeOffset(2026, 10, 15, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeStreamStore _store = new(Id, Table);
    private readonly FakeKeyStore _keys = new();
    private readonly FakeKekProvider _keks = new FakeKekProvider().Add("k1");
    private readonly InMemoryClusterStateProvider _state = new();
    private GatewayOptions _opts = new();
    private readonly CdcStreamCrypto _crypto;
    private readonly CdcStreamSignal _signal;
    private CdcStreamTailHub? _hub;

    public CdcStreamTailHubTests()
    {
        var monitor = Substitute.For<IOptionsMonitor<GatewayOptions>>();
        monitor.CurrentValue.Returns(_ => _opts);
        _monitor = monitor;
        _crypto = new CdcStreamCrypto(new CdcStreamKeyring(_keys, _keks, monitor, _time), NullLogger<CdcStreamCrypto>.Instance);
        _signal = new CdcStreamSignal(_state, NullLogger<CdcStreamSignal>.Instance);
    }

    private readonly IOptionsMonitor<GatewayOptions> _monitor;

    private CdcStreamTailHub Hub() => _hub ??= new CdcStreamTailHub(_store, _crypto, _signal, _monitor, NullLogger<CdcStreamTailHub>.Instance, _time);

    public async ValueTask DisposeAsync()
    {
        if (_hub is not null) await _hub.DisposeAsync();
    }

    private async Task<CdcStreamEventRecord> AppendAsync(long offset, string amount = "1", string tenant = "acme")
    {
        var payload = new CdcChangePayload(
            new Dictionary<string, object?> { ["Id"] = (int)offset }, null, new Dictionary<string, object?> { ["Amount"] = amount }, false, false);
        var blob = await _crypto.ProtectEventAsync(Id, offset, CdcStreamEventKind.Change, CdcTenantScope.Row, tenant, null, CdcPayloadCodec.EncodeChange(payload));
        var rec = new CdcStreamEventRecord(Id, offset, offset, CdcStreamEventKind.Change, CdcOperation.Insert, CdcTenantScope.Row, tenant, null, blob, _time.GetUtcNow());
        _store.Add(rec);
        return rec;
    }

    private async Task<CdcStreamDelivery> NextAsync(IAsyncEnumerator<CdcStreamDelivery> e)
    {
        (await e.MoveNextAsync().AsTask().WaitAsync(Guard)).ShouldBeTrue();
        return e.Current;
    }

    [Fact]
    public async Task Attach_DeliversDecryptedEventsInOrder_AfterSignal()
    {
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var first = e.MoveNextAsync().AsTask();
        await AppendAsync(1, "a");
        await AppendAsync(2, "b");
        await _signal.NotifyAdvancedAsync(Id, 2);

        (await first.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(1);
        e.Current.Change!.After!["Amount"].ShouldBe("a");
        e.Current.Table.ShouldBe(Table);
        (await NextAsync(e)).Record.Offset.ShouldBe(2);
    }

    [Fact]
    public async Task Attach_StartsAtTheHead_NoHistoryReplay()
    {
        await AppendAsync(1);
        await AppendAsync(2);
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        await AppendAsync(3, "new");
        await _signal.NotifyAdvancedAsync(Id, 3);
        (await next.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(3);
    }

    [Fact]
    public async Task Poll_DeliversWithoutSignal_WhenTimeAdvances()
    {
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        await AppendAsync(1);
        for (var i = 0; i < 200_000 && !next.IsCompleted; i++)
        {
            _time.Advance(TimeSpan.FromMilliseconds(1000));
            await Task.Yield();
        }

        (await next).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(1);
    }

    [Fact]
    public async Task TwoSubscribers_ShareOneReader_AndGetIndependentButIdenticalDeliveries()
    {
        var hub = Hub();
        await using var a = hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        await using var b = hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var ta = a.MoveNextAsync().AsTask();
        var tb = b.MoveNextAsync().AsTask();
        hub.ActiveReaders.ShouldBe(1);
        await AppendAsync(1);
        await _signal.NotifyAdvancedAsync(Id, 1);
        (await ta.WaitAsync(Guard)).ShouldBeTrue();
        (await tb.WaitAsync(Guard)).ShouldBeTrue();
        a.Current.ShouldBeSameAs(b.Current); // decrypted once, shared immutable delivery
    }

    [Fact]
    public async Task Delivery_PayloadIsImmutable()
    {
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        await AppendAsync(1);
        await _signal.NotifyAdvancedAsync(Id, 1);
        await next.WaitAsync(Guard);
        Should.Throw<NotSupportedException>(() => ((IDictionary<string, object?>)e.Current.Change!.After!)["Amount"] = "tampered");
    }

    [Fact]
    public async Task LastSubscriberLeaving_StopsTheReader()
    {
        var hub = Hub();
        var e = hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        hub.ActiveReaders.ShouldBe(1);
        await AppendAsync(1);
        await _signal.NotifyAdvancedAsync(Id, 1);
        await next.WaitAsync(Guard);
        await e.DisposeAsync();
        hub.ActiveReaders.ShouldBe(0);
    }

    [Fact]
    public async Task UnknownStream_CompletesImmediately()
    {
        var other = new CdcStreamId("fedcba9876543210fedcba9876543210");
        await foreach (var _ in Hub().AttachAsync(other, null, CancellationToken.None)) throw new InvalidOperationException("no delivery expected");
    }

    [Fact]
    public async Task Overflow_CompletesThatSubscriberWithResyncRequired_OthersUnaffected()
    {
        _opts = new GatewayOptions { CdcStream = new CdcStreamOptions { SubscriberBufferSize = 2 } };
        var hub = Hub();
        await using var slow = hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var pending = slow.MoveNextAsync().AsTask(); // registers the slow subscriber; never consumed further
        for (var i = 1; i <= 5; i++) await AppendAsync(i);
        await _signal.NotifyAdvancedAsync(Id, 5);

        // The first MoveNext completes with buffered data; drain until the overflow surfaces.
        (await pending.WaitAsync(Guard)).ShouldBeTrue();
        var ex = await Should.ThrowAsync<CdcResyncRequiredException>(async () =>
        {
            while (await slow.MoveNextAsync().AsTask().WaitAsync(Guard)) { }
        });
        ex.Message.ShouldBe("CDC_RESYNC_REQUIRED");
        ex.LastDeliveredOffset.ShouldBeGreaterThan(0);
    }

    [Fact]
    public async Task FromOffset_CatchesUpFromTheStore_ThenJoinsLive_WithoutDuplicateOrHole()
    {
        await AppendAsync(1);
        await AppendAsync(2);
        await AppendAsync(3);
        await using var e = Hub().AttachAsync(Id, 2, CancellationToken.None).GetAsyncEnumerator();
        var offsets = new List<long>();
        offsets.Add((await NextAsync(e)).Record.Offset);
        offsets.Add((await NextAsync(e)).Record.Offset);
        var live = e.MoveNextAsync().AsTask();
        await AppendAsync(4);
        await _signal.NotifyAdvancedAsync(Id, 4);
        (await live.WaitAsync(Guard)).ShouldBeTrue();
        offsets.Add(e.Current.Record.Offset);
        offsets.ShouldBe([2L, 3L, 4L]);
    }

    /// <summary>SEC-CDC99-02: replay older than the resume window is refused, never silent.</summary>
    [Fact]
    public async Task FromOffset_OlderThanResumeWindow_RequiresResync()
    {
        await AppendAsync(1);
        _time.Advance(TimeSpan.FromSeconds(301));
        await AppendAsync(2);
        await using var e = Hub().AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();
        await Should.ThrowAsync<CdcResyncRequiredException>(async () => await e.MoveNextAsync());
    }

    [Fact]
    public async Task FromOffset_BeyondHeadPlusOne_IsRejected()
    {
        await AppendAsync(1);
        await using var e = Hub().AttachAsync(Id, 5, CancellationToken.None).GetAsyncEnumerator();
        await Should.ThrowAsync<ArgumentOutOfRangeException>(async () => await e.MoveNextAsync());
    }

    /// <summary>SEC-CDC99-17: the number of concurrent catch-up readers per node is bounded.</summary>
    [Fact]
    public async Task CatchUp_IsBoundedPerNode()
    {
        _opts = new GatewayOptions { CdcStream = new CdcStreamOptions { MaxConcurrentCatchUps = 1 } };
        await AppendAsync(1);
        await AppendAsync(2);
        var hub = Hub();
        await using var first = hub.AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();
        (await first.MoveNextAsync()).ShouldBeTrue(); // catch-up of the first still active (offset 2 pending)
        await using var second = hub.AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();
        await Should.ThrowAsync<CdcResyncRequiredException>(async () => await second.MoveNextAsync());
    }

    /// <summary>SEC-CDC99-18: a range removed by retention surfaces as an explicit gap.</summary>
    [Fact]
    public async Task FromOffset_BelowTail_YieldsExplicitGap_ThenContinues()
    {
        await AppendAsync(1);
        await AppendAsync(2);
        await AppendAsync(3);
        await _store.PurgeAsync(Id, 3, 100, 1);
        await using var e = Hub().AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();
        var gap = await NextAsync(e);
        gap.Record.Kind.ShouldBe(CdcStreamEventKind.Gap);
        gap.Control!.StoredVersion.ShouldBe(1);
        gap.Control.MinValidVersion.ShouldBe(3);
        gap.Change.ShouldBeNull();
        (await NextAsync(e)).Record.Offset.ShouldBe(3);
    }

    [Fact]
    public async Task LiveReader_BehindTail_EmitsGap()
    {
        var readGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _store.GateReads = readGate;

        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        await AppendAsync(1);
        await AppendAsync(2);
        await AppendAsync(3);
        await _store.PurgeAsync(Id, 3, 100, 1);
        _store.GateReads = null;
        readGate.TrySetResult();

        await _signal.NotifyAdvancedAsync(Id, 3);
        (await next.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Kind.ShouldBe(CdcStreamEventKind.Gap);
        (await NextAsync(e)).Record.Offset.ShouldBe(3);
    }

    /// <summary>Fail closed: an undecryptable event is never skipped; delivery resumes in order once it is readable.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task UndecryptableEvent_IsNeverSkipped_AndDeliveredOnceReadable()
    {
        var gated = new GatedCrypto(_crypto, blockedOffset: 2);
        _hub = new CdcStreamTailHub(_store, gated, _signal, _monitor, NullLogger<CdcStreamTailHub>.Instance, _time);
        await using var e = _hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        await AppendAsync(1, "ok");
        await AppendAsync(2, "two");
        await AppendAsync(3, "three");
        await _signal.NotifyAdvancedAsync(Id, 3);

        (await next.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(1);
        var blocked = e.MoveNextAsync().AsTask();
        for (var i = 0; i < 200_000 && Volatile.Read(ref gated.BlockedAttempts) < 2 * CdcStreamTailHub.MaxConsecutiveDecodeFailures; i++)
        {
            _time.Advance(TimeSpan.FromMilliseconds(1000));
            await Task.Yield();
        }

        gated.BlockedAttempts.ShouldBeGreaterThanOrEqualTo(2 * CdcStreamTailHub.MaxConsecutiveDecodeFailures);
        blocked.IsCompleted.ShouldBeFalse(); // offset 3 was not delivered past the unreadable offset 2

        gated.Released = true;
        await _signal.NotifyAdvancedAsync(Id, 3);
        (await blocked.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(2);
        (await NextAsync(e)).Record.Offset.ShouldBe(3);
    }

    [Fact]
    public async Task ControlEvents_AreDecodedWithoutRowData()
    {
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var next = e.MoveNextAsync().AsTask();
        var blob = await _crypto.ProtectEventAsync(Id, 1, CdcStreamEventKind.WatermarkExpired, CdcTenantScope.Shared, null, null,
            CdcPayloadCodec.EncodeControl(new CdcControlPayload("watermark_expired", 1, 5, 9)));
        _store.Add(new CdcStreamEventRecord(Id, 1, 9, CdcStreamEventKind.WatermarkExpired, null, CdcTenantScope.Shared, null, null, blob, _time.GetUtcNow()));
        await _signal.NotifyAdvancedAsync(Id, 1);
        (await next.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Change.ShouldBeNull();
        e.Current.Control!.CurrentVersion.ShouldBe(9);
    }

    [Fact]
    public async Task TamperedRecord_ExceedingRetryThreshold_PublishesPoisonGap_RecordsMetric_AndContinuesToNextOffset()
    {
        long poisonedMetricTotal = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (ReferenceEquals(instrument.Meter, GatewayDiagnostics.Meter)
                && instrument.Name == "autheris_cdc_stream_poisoned_events_total")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, _, _) => Interlocked.Add(ref poisonedMetricTotal, value));
        listener.Start();

        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var first = e.MoveNextAsync().AsTask();

        await AppendAsync(1, "one");
        var payloadTwo = new CdcChangePayload(
            new Dictionary<string, object?> { ["Id"] = 2 }, null, new Dictionary<string, object?> { ["Amount"] = "two" }, false, false);
        var validBlob = await _crypto.ProtectEventAsync(Id, 2, CdcStreamEventKind.Change, CdcTenantScope.Row, "acme", null, CdcPayloadCodec.EncodeChange(payloadTwo));
        // Tamper the stored ciphertext at offset 2 so AES-GCM authentication fails permanently.
        var tamperedData = (byte[])validBlob.Data.Clone();
        tamperedData[^1] ^= 0xFF;
        _store.Add(new CdcStreamEventRecord(Id, 2, 2, CdcStreamEventKind.Change, CdcOperation.Insert, CdcTenantScope.Row, "acme", null,
            new CdcProtectedBlob(validBlob.DekId, tamperedData), _time.GetUtcNow()));
        await AppendAsync(3, "three");
        await _signal.NotifyAdvancedAsync(Id, 3);

        (await first.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(1);
        e.Current.Change!.After!["Amount"].ShouldBe("one");

        // Advance time across poll cycles until the bounded decode failure threshold trips and emits the gap marker.
        var second = e.MoveNextAsync().AsTask();
        for (var i = 0; i < 200_000 && !second.IsCompleted; i++)
        {
            _time.Advance(TimeSpan.FromMilliseconds(1000));
            await Task.Yield();
        }

        (await second.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Kind.ShouldBe(CdcStreamEventKind.Gap);
        e.Current.Record.Offset.ShouldBe(2);
        e.Current.Change.ShouldBeNull();
        e.Current.Control!.Reason.ShouldBe("poison");
        e.Current.Control.StoredVersion.ShouldBe(2);
        e.Current.Control.MinValidVersion.ShouldBe(3);

        var third = await NextAsync(e);
        third.Record.Offset.ShouldBe(3);
        third.Change!.After!["Amount"].ShouldBe("three");

        Interlocked.Read(ref poisonedMetricTotal).ShouldBe(1);
    }

    [Fact]
    public async Task CorruptPayloadCodec_ExceedingRetryThreshold_PublishesPoisonGap_AndContinuesToNextOffset()
    {
        await using var e = Hub().AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var first = e.MoveNextAsync().AsTask();

        await AppendAsync(1, "one");
        var badBlob = await _crypto.ProtectEventAsync(Id, 2, CdcStreamEventKind.Change, CdcTenantScope.Row, "acme", null, "{corrupt"u8.ToArray());
        _store.Add(new CdcStreamEventRecord(Id, 2, 2, CdcStreamEventKind.Change, CdcOperation.Insert, CdcTenantScope.Row, "acme", null, badBlob, _time.GetUtcNow()));
        await AppendAsync(3, "three");
        await _signal.NotifyAdvancedAsync(Id, 3);

        (await first.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Offset.ShouldBe(1);

        var second = e.MoveNextAsync().AsTask();
        for (var i = 0; i < 200_000 && !second.IsCompleted; i++)
        {
            _time.Advance(TimeSpan.FromMilliseconds(1000));
            await Task.Yield();
        }

        (await second.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Kind.ShouldBe(CdcStreamEventKind.Gap);
        e.Current.Record.Offset.ShouldBe(2);
        e.Current.Control!.Reason.ShouldBe("poison");

        var third = await NextAsync(e);
        third.Record.Offset.ShouldBe(3);
        third.Change!.After!["Amount"].ShouldBe("three");
    }

    private async Task AppendTamperedAsync(long offset)
    {
        var payload = new CdcChangePayload(
            new Dictionary<string, object?> { ["Id"] = (int)offset }, null, new Dictionary<string, object?> { ["Amount"] = "x" }, false, false);
        var blob = await _crypto.ProtectEventAsync(Id, offset, CdcStreamEventKind.Change, CdcTenantScope.Row, "acme", null, CdcPayloadCodec.EncodeChange(payload));
        var tampered = (byte[])blob.Data.Clone();
        tampered[^1] ^= 0xFF;
        _store.Add(new CdcStreamEventRecord(Id, offset, offset, CdcStreamEventKind.Change, CdcOperation.Insert, CdcTenantScope.Row, "acme", null,
            new CdcProtectedBlob(blob.DekId, tampered), _time.GetUtcNow()));
    }

    // The clock only moves while the hub is parked on a fake timer, so busy-thread-pool time never burns fake time.
    // The catch-up path holds exactly one timer (its retry delay), so each attempt overshoots by at most 1 s:
    // 10 attempts need 1+2+4+8+16+30*5 = 181 s of retry delay, plus at most 10 s of overshoot and 30 s for the
    // release step, i.e. <= 222 s against the 300 s resume window.
    private async Task AdvanceUntilAsync(Func<bool> condition)
    {
        for (var i = 0; i < 200_000 && !condition(); i++)
        {
            await WaitHelper.WaitUntil(() => condition() || _time.PendingTimers > 0, WaitHelper.HangGuard, "hub must be parked on a timer or done");
            if (!condition())
            {
                _time.Advance(TimeSpan.FromMilliseconds(1000));
            }
        }

        condition().ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TransientKeyFailure_BeyondPoisonThreshold_NeverPublishesGap()
    {
        var gated = new GatedCrypto(_crypto, blockedOffset: 2);
        _hub = new CdcStreamTailHub(_store, gated, _signal, _monitor, NullLogger<CdcStreamTailHub>.Instance, _time);
        await using var e = _hub.AttachAsync(Id, null, CancellationToken.None).GetAsyncEnumerator();
        var first = e.MoveNextAsync().AsTask();
        await AppendAsync(1);
        await AppendAsync(2);
        await _signal.NotifyAdvancedAsync(Id, 2);
        (await first.WaitAsync(Guard)).ShouldBeTrue();

        var second = e.MoveNextAsync().AsTask();
        await AdvanceUntilAsync(() => Volatile.Read(ref gated.BlockedAttempts) >= 4 * CdcStreamTailHub.MaxConsecutiveDecodeFailures);
        second.IsCompleted.ShouldBeFalse();

        gated.Released = true;
        await _signal.NotifyAdvancedAsync(Id, 2);
        (await second.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Kind.ShouldBe(CdcStreamEventKind.Change);
        e.Current.Record.Offset.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RetryDelay_GrowsExponentially_AndIsCapped()
    {
        var poll = TimeSpan.FromMilliseconds(250);
        CdcStreamTailHub.RetryDelay(poll, 1).ShouldBe(poll);
        CdcStreamTailHub.RetryDelay(poll, 2).ShouldBe(TimeSpan.FromMilliseconds(500));
        CdcStreamTailHub.RetryDelay(poll, 4).ShouldBe(TimeSpan.FromMilliseconds(2000));
        CdcStreamTailHub.RetryDelay(poll, 20).ShouldBe(TimeSpan.FromSeconds(30));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(64)]
    [InlineData(int.MaxValue)]
    public void RetryDelay_LargeFailureCount_DoesNotOverflow(int failures)
    {
        CdcStreamTailHub.RetryDelay(TimeSpan.FromMilliseconds(250), failures).ShouldBe(TimeSpan.FromSeconds(30));
        CdcStreamTailHub.RetryDelay(TimeSpan.FromMilliseconds(int.MaxValue), failures).ShouldBe(TimeSpan.FromMilliseconds(int.MaxValue));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CatchUp_TamperedRecord_YieldsPoisonGap_AndContinues()
    {
        await AppendAsync(1, "one");
        await AppendTamperedAsync(2);
        await AppendAsync(3, "three");
        await using var e = Hub().AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();

        (await NextAsync(e)).Record.Offset.ShouldBe(1);
        var gap = await NextAsync(e);
        gap.Record.Kind.ShouldBe(CdcStreamEventKind.Gap);
        gap.Control!.Reason.ShouldBe("poison");
        gap.Control.StoredVersion.ShouldBe(2);
        gap.Control.MinValidVersion.ShouldBe(3);
        var third = await NextAsync(e);
        third.Record.Offset.ShouldBe(3);
        third.Change!.After!["Amount"].ShouldBe("three");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CatchUp_TransientKeyFailure_RetriesWithoutAdvancing_ThenDelivers()
    {
        var gated = new GatedCrypto(_crypto, blockedOffset: 2);
        _hub = new CdcStreamTailHub(_store, gated, _signal, _monitor, NullLogger<CdcStreamTailHub>.Instance, _time);
        await AppendAsync(1, "one");
        await AppendAsync(2, "two");
        await AppendAsync(3, "three");
        await using var e = _hub.AttachAsync(Id, 1, CancellationToken.None).GetAsyncEnumerator();

        (await NextAsync(e)).Record.Offset.ShouldBe(1);
        var blocked = e.MoveNextAsync().AsTask();
        await AdvanceUntilAsync(() => Volatile.Read(ref gated.BlockedAttempts) >= 2 * CdcStreamTailHub.MaxConsecutiveDecodeFailures);
        blocked.IsCompleted.ShouldBeFalse();

        gated.Released = true;
        await AdvanceUntilAsync(() => blocked.IsCompleted);
        (await blocked.WaitAsync(Guard)).ShouldBeTrue();
        e.Current.Record.Kind.ShouldBe(CdcStreamEventKind.Change);
        e.Current.Record.Offset.ShouldBe(2);
        (await NextAsync(e)).Record.Offset.ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TransientKeyFailure_CancellationDuringBackoff_StopsWithoutAdvancing()
    {
        var gated = new GatedCrypto(_crypto, blockedOffset: 1);
        _hub = new CdcStreamTailHub(_store, gated, _signal, _monitor, NullLogger<CdcStreamTailHub>.Instance, _time);
        await AppendAsync(1, "one");
        await AppendAsync(2, "two");
        using var cts = new CancellationTokenSource();
        await using var e = _hub.AttachAsync(Id, 1, cts.Token).GetAsyncEnumerator();

        var pending = e.MoveNextAsync().AsTask();
        using var guard = new CancellationTokenSource(Guard);
        while (Volatile.Read(ref gated.BlockedAttempts) < 1)
        {
            guard.Token.ThrowIfCancellationRequested();
            await Task.Yield();
        }

        await cts.CancelAsync();
        var canceled = false;
        try
        {
            await pending.WaitAsync(Guard);
        }
        catch (OperationCanceledException)
        {
            canceled = true;
        }

        canceled.ShouldBeTrue();
        var attempts = Volatile.Read(ref gated.BlockedAttempts);
        _time.Advance(TimeSpan.FromMinutes(2));
        await Task.Yield();
        Volatile.Read(ref gated.BlockedAttempts).ShouldBe(attempts);
    }

    /// <summary>Test crypto that refuses one offset until released, counting the attempts.</summary>
    private sealed class GatedCrypto(ICdcStreamCrypto inner, long blockedOffset) : ICdcStreamCrypto
    {
        public volatile bool Released;
        public int BlockedAttempts;

        public ValueTask<CdcProtectedBlob> ProtectEventAsync(CdcStreamId id, long offset, CdcStreamEventKind kind, CdcTenantScope scope, string? tenantId, string? priorTenantId, ReadOnlyMemory<byte> plaintext, CancellationToken ct = default) =>
            inner.ProtectEventAsync(id, offset, kind, scope, tenantId, priorTenantId, plaintext, ct);

        public ValueTask<byte[]> UnprotectEventAsync(CdcStreamEventRecord record, CancellationToken ct = default)
        {
            if (record.Offset == blockedOffset && !Released)
            {
                Interlocked.Increment(ref BlockedAttempts);
                throw new CdcStreamKeyUnavailableException();
            }

            return inner.UnprotectEventAsync(record, ct);
        }

        public ValueTask<CdcProtectedBlob> ProtectImageAsync(CdcStreamId id, byte[] fingerprint, ReadOnlyMemory<byte> plaintext, CancellationToken ct = default) => inner.ProtectImageAsync(id, fingerprint, plaintext, ct);

        public ValueTask<byte[]> UnprotectImageAsync(CdcStreamId id, CdcRowImageRecord image, CancellationToken ct = default) => inner.UnprotectImageAsync(id, image, ct);

        public ValueTask<byte[]> FingerprintAsync(CdcStreamId id, IReadOnlyList<object?> keyValues, CancellationToken ct = default) => inner.FingerprintAsync(id, keyValues, ct);
    }
}
