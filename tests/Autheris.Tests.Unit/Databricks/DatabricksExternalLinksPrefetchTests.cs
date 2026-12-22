namespace Autheris.Tests.Unit.Databricks;

using System.Diagnostics;
using System.Net;
using System.Net.Http;
using Autheris.Application.Runtime.Budgets;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Common;
using Shouldly;
using Xunit;
using Xunit.Abstractions;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>#2024: EXTERNAL_LINKS chunks downloaded ahead in parallel while rows are delivered in strict chunk order (HTTP fakes only).</summary>
public sealed class DatabricksExternalLinksPrefetchTests(ITestOutputHelper output)
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task Rows_stay_in_chunk_order_when_a_later_chunk_finishes_first()
    {
        ChunkedResult? result = null;
        result = new ChunkedResult(4, async (index, ct) =>
        {
            if (index == 0)
            {
                // chunk 0 answers only after all later chunks were fully downloaded
                await WaitHelper.WaitUntil(() => result!.CompletedDownloads >= 3, Guard);
            }

            return null;
        });

        await using var reader = await result.OpenAsync(prefetch: 3);

        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);
        result.Started.OrderBy(i => i).ShouldBe([0, 1, 2, 3]);
    }

    [Fact]
    public async Task At_most_the_configured_number_of_chunks_ahead_plus_the_current_one_download_at_once()
    {
        var result = new ChunkedResult(10) { Latency = TimeSpan.FromMilliseconds(60) };

        await using var reader = await result.OpenAsync(prefetch: 2);
        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);

        result.MaxConcurrentDownloads.ShouldBe(3);
    }

    [Fact]
    public async Task Prefetch_zero_downloads_one_chunk_at_a_time()
    {
        var result = new ChunkedResult(5) { Latency = TimeSpan.FromMilliseconds(20) };

        await using var reader = await result.OpenAsync(prefetch: 0);
        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);

        result.MaxConcurrentDownloads.ShouldBe(1);
    }

    [Fact]
    public async Task A_slow_consumer_never_has_more_than_the_configured_chunks_ahead()
    {
        var result = new ChunkedResult(12);
        var inFlight = new GlobalInFlightByteBudget(64L * 1024 * 1024);

        await using var reader = await result.OpenAsync(prefetch: 2, inFlight: inFlight);
        (await reader.ReadAsync()).ShouldBeTrue();
        await WaitHelper.WaitUntil(() => result.CompletedDownloads == 3, Guard);

        // the chunk being read plus two ahead
        result.Started.Count.ShouldBe(3);
        inFlight.CurrentBytes.ShouldBe(3 * DatabricksChunkBuffer.SegmentBytes);
        // links are requested only when a slot is free, not for the whole result
        result.Databricks.Requests.Count(r => r.Uri.AbsolutePath.Contains("/result/chunks/", StringComparison.Ordinal)).ShouldBe(2);
    }

    [Fact]
    public async Task Parallel_download_is_faster_than_the_sequential_one_with_latency_on_every_chunk()
    {
        var sequential = new ChunkedResult(8) { Latency = TimeSpan.FromMilliseconds(100) };
        var parallel = new ChunkedResult(8) { Latency = TimeSpan.FromMilliseconds(100) };

        var watch = Stopwatch.StartNew();
        await using (var reader = await sequential.OpenAsync(prefetch: 0))
        {
            (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(sequential.ExpectedRows);
        }

        var sequentialTime = watch.Elapsed;
        watch.Restart();
        await using (var reader = await parallel.OpenAsync(prefetch: 3))
        {
            (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(parallel.ExpectedRows);
        }

        var parallelTime = watch.Elapsed;
        output.WriteLine($"SIMULATION (fake HTTP handlers, 100 ms latency per chunk, 8 chunks): sequential {sequentialTime.TotalMilliseconds:F0} ms, parallel (3 ahead) {parallelTime.TotalMilliseconds:F0} ms");
        parallelTime.ShouldBeLessThan(sequentialTime * 0.7);
    }

    [Fact]
    public async Task A_consumer_that_is_slow_does_not_time_out_the_downloads_ahead()
    {
        var result = new ChunkedResult(6);
        var clock = Clock();
        await using var reader = await result.OpenAsync(prefetch: 3, clock);
        (await reader.ReadAsync()).ShouldBeTrue();
        await WaitHelper.WaitUntil(() => result.CompletedDownloads == 4, Guard);

        clock.Advance(TimeSpan.FromMinutes(10));

        var rest = new List<string> { $"{reader.GetValue(0)}|{reader.GetString(1)}" };
        rest.AddRange(await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard));
        rest.ShouldBe(result.ExpectedRows);
        result.CancelRequests.ShouldBe(0);
    }

    [Fact]
    public async Task A_stalled_download_ahead_times_out_and_the_statement_is_cancelled_once()
    {
        var stalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var result = new ChunkedResult(4, (index, ct) => Task.FromResult<HttpResponseMessage?>(index == 1
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new NeverEndingStream(stalled), 64) }
            : null));
        var clock = Clock();
        await using var reader = await result.OpenAsync(prefetch: 2, clock);
        await stalled.Task.WaitAsync(Guard);

        clock.Advance(TimeSpan.FromSeconds(31));

        var ex = await CaptureAsync(() => ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard));
        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.Timeout);
        result.CancelRequests.ShouldBe(1);
    }

    [Fact]
    public async Task A_chunk_that_arrives_slowly_but_steadily_is_not_cut_off_by_the_read_deadline()
    {
        var clock = Clock();
        ChunkedResult? result = null;
        // four parts, 20 seconds each: longer than the 30 second command timeout in total, never stalled for that long
        result = new ChunkedResult(1, (index, ct) => Task.FromResult<HttpResponseMessage?>(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SteadyStream(result!.Chunks[index], 4, () => clock.Advance(TimeSpan.FromSeconds(20)))) }));

        await using var reader = await result.OpenAsync(prefetch: 2, clock);

        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);
        result.CancelRequests.ShouldBe(0);
    }

    [Fact]
    public void Downloading_ahead_stops_at_half_of_the_process_wide_budget()
    {
        var budget = new GlobalInFlightByteBudget(4L * DatabricksChunkBuffer.SegmentBytes);
        using var buffer = new DatabricksChunkBuffer(budget);

        buffer.TryAddSegment(out _).ShouldBeTrue();
        buffer.TryAddSegment(out _).ShouldBeTrue();
        buffer.TryAddSegment(out _).ShouldBeFalse();

        budget.TryReserve(2L * DatabricksChunkBuffer.SegmentBytes, out var other).ShouldBeTrue("the other half stays free for other requests");
        other.Dispose();
    }

    [Fact]
    public void Refunded_bytes_of_a_discarded_download_can_be_charged_again()
    {
        var bytes = new DatabricksByteBudget(10);
        bytes.Charge(8);
        bytes.Refund(8);

        bytes.Charge(10);

        bytes.Remaining.ShouldBe(0);
    }

    [Fact]
    public async Task Failures_of_several_downloads_cancel_the_statement_once_and_no_buffer_stays_reserved()
    {
        var inFlight = new GlobalInFlightByteBudget(64L * 1024 * 1024);
        var result = new ChunkedResult(6, (index, ct) => Task.FromResult<HttpResponseMessage?>(index is 2 or 3
            ? new HttpResponseMessage(HttpStatusCode.InternalServerError)
            : null));

        await using var reader = await result.OpenAsync(prefetch: 4, inFlight: inFlight);
        var ex = await CaptureAsync(() => ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.Http);
        result.CancelRequests.ShouldBe(1);
        await reader.DisposeAsync();
        inFlight.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task Cancelling_the_caller_while_waiting_ends_the_stream_and_cancels_the_statement_once()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var result = new ChunkedResult(3, async (index, ct) =>
        {
            if (index == 1)
            {
                await gate.Task.WaitAsync(ct);
            }

            return null;
        });
        using var cts = new CancellationTokenSource();
        await using var reader = await result.OpenAsync(prefetch: 2);
        (await reader.ReadAsync(cts.Token)).ShouldBeTrue();
        (await reader.ReadAsync(cts.Token)).ShouldBeTrue();
        cts.CancelAfter(100);

        // the third row needs chunk 1, which is still downloading
        await Should.ThrowAsync<OperationCanceledException>(() => reader.ReadAsync(cts.Token)).WaitAsync(Guard);

        result.CancelRequests.ShouldBe(1);
        gate.TrySetResult();
    }

    [Fact]
    public async Task Early_dispose_returns_every_buffer_to_the_process_wide_budget()
    {
        var inFlight = new GlobalInFlightByteBudget(64L * 1024 * 1024);
        var result = new ChunkedResult(10) { Latency = TimeSpan.FromMilliseconds(30) };

        var reader = await result.OpenAsync(prefetch: 4, inFlight: inFlight);
        (await reader.ReadAsync()).ShouldBeTrue();
        await WaitHelper.WaitUntil(() => inFlight.CurrentBytes > 0, Guard);
        inFlight.CurrentBytes.ShouldBeGreaterThan(0);

        await reader.DisposeAsync();

        inFlight.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task An_exhausted_process_wide_budget_falls_back_to_fewer_chunks_ahead_without_failing()
    {
        // room for one segment only: the chunk being read holds it, every download ahead gives up and is streamed when its turn comes
        var inFlight = new GlobalInFlightByteBudget(DatabricksChunkBuffer.SegmentBytes);
        var result = new ChunkedResult(6) { Latency = TimeSpan.FromMilliseconds(20) };

        await using var reader = await result.OpenAsync(prefetch: 3, inFlight: inFlight);
        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);

        result.CancelRequests.ShouldBe(0);
        await reader.DisposeAsync();
        inFlight.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task Results_that_compete_for_a_small_budget_all_finish_without_waiting_for_each_other()
    {
        var inFlight = new GlobalInFlightByteBudget(2L * DatabricksChunkBuffer.SegmentBytes);
        var results = Enumerable.Range(0, 4).Select(_ => new ChunkedResult(6) { Latency = TimeSpan.FromMilliseconds(10) }).ToArray();

        var all = results.Select(async result =>
        {
            await using var reader = await result.OpenAsync(prefetch: 4, inFlight: inFlight);
            return await ChunkedResult.ReadAllAsync(reader);
        }).ToArray();

        var rows = await Task.WhenAll(all).WaitAsync(Guard);
        for (var i = 0; i < results.Length; i++)
        {
            rows[i].ShouldBe(results[i].ExpectedRows);
        }

        inFlight.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task A_link_that_expired_before_its_turn_is_refreshed_once_through_the_chunk_endpoint()
    {
        var result = new ChunkedResult(3, expiry: (i, call) => i == 2 && call == 1 ? Now.AddSeconds(10) : Now.AddMinutes(15));

        await using var reader = await result.OpenAsync(prefetch: 2);

        (await ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard)).ShouldBe(result.ExpectedRows);
        // once to obtain the link, once to refresh it (it expires within the margin)
        result.ChunkLinkRequests(2).ShouldBe(2);
    }

    [Fact]
    public async Task Chunk_buffer_reads_back_what_was_written_across_segments_and_returns_its_budget()
    {
        var budget = new GlobalInFlightByteBudget(4L * DatabricksChunkBuffer.SegmentBytes);
        var data = new byte[DatabricksChunkBuffer.SegmentBytes + 1234];
        Random.Shared.NextBytes(data);
        var buffer = new DatabricksChunkBuffer(budget);
        var offset = 0;
        while (offset < data.Length)
        {
            buffer.TryAddSegment(out var segment).ShouldBeTrue();
            var n = Math.Min(segment.Length, data.Length - offset);
            data.AsMemory(offset, n).CopyTo(segment);
            offset += n;
            if (n < segment.Length)
            {
                buffer.Seal(n);
            }
        }

        budget.CurrentBytes.ShouldBe(2L * DatabricksChunkBuffer.SegmentBytes);
        using var copy = new MemoryStream();
        await buffer.CopyToAsync(copy);
        copy.ToArray().ShouldBe(data);

        buffer.Dispose();
        buffer.Dispose();
        budget.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public void Chunk_buffer_does_not_wait_for_budget_when_it_is_exhausted()
    {
        var budget = new GlobalInFlightByteBudget(2L * DatabricksChunkBuffer.SegmentBytes);
        using var buffer = new DatabricksChunkBuffer(budget);

        buffer.TryAddSegment(out _).ShouldBeTrue();
        buffer.TryAddSegment(out _).ShouldBeFalse();
    }
}
