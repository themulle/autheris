namespace Autheris.Tests.Unit.Databricks;

using System.Net;
using System.Net.Http;
using Autheris.Application.Runtime.Budgets;
using Autheris.Infrastructure.Databricks;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>#2024 SEC-1..SEC-6: chunks downloaded ahead keep the storage confinement and the byte budget of the one-at-a-time path.</summary>
[Trait("Category", "Security")]
public sealed class DatabricksExternalLinksPrefetchSecurityTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task SEC6_bytes_downloaded_ahead_are_charged_to_the_streamed_byte_budget_before_they_are_buffered()
    {
        var inFlight = new GlobalInFlightByteBudget(64L * 1024 * 1024);
        var big = new byte[600_000];
        var result = new ChunkedResult(3, (index, ct) => Task.FromResult<HttpResponseMessage?>(index == 1
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new CountingStream(big), 64) }
            : null));
        var maxBytes = result.Chunks.Sum(c => (long)c.Length) + 1000;

        await using var reader = await result.OpenAsync(prefetch: 2, inFlight: inFlight, maxBytes: maxBytes);
        var ex = await CaptureAsync(() => ChunkedResult.ReadAllAsync(reader).WaitAsync(Guard));

        ex.ShouldBeOfType<DatabricksResultTooLargeException>();
        result.CancelRequests.ShouldBe(1);
        await reader.DisposeAsync();
        inFlight.CurrentBytes.ShouldBe(0);
    }

    [Fact]
    public async Task SEC1_a_later_chunk_outside_the_allowlist_is_never_requested_when_downloading_ahead()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var databricks = Databricks(
            SucceededLinks(Link(0, 1, chunk.Length, next: 1), 2, chunk.Length * 2L),
            r => r.Uri.AbsolutePath == ChunkPath(1)
                ? Ok(ChunkLinks(Link(1, 1, chunk.Length, url: "https://evil.example.com/results/chunk1?sig=x")))
                : null);
        var storage = new FakeStorageHandler(_ => Bytes(chunk));
        var options = ExternalOptions(prefetchChunks: 3);
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        var ex = await CaptureAsync(async () =>
        {
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
            }
        });

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        storage.Requests.ShouldAllBe(r => r.Uri.Host == StorageHost);
        storage.Requests.Count.ShouldBe(1);
        databricks.Requests.Count(IsCancel).ShouldBe(1);
        databricks.Requests.ShouldAllBe(r => r.Uri.Host == Host);
        ex.Message.ShouldNotContain(Signature);
        storage.Requests.ShouldAllBe(r => !r.Headers.ContainsKey("Authorization"));
    }

    [Fact]
    public async Task SEC6_the_byte_budget_is_thread_safe_under_concurrent_downloads()
    {
        var budget = new DatabricksByteBudget(8 * 10_000);

        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (var i = 0; i < 10_000; i++)
            {
                budget.Charge(1);
            }
        }))).WaitAsync(Guard);

        budget.Remaining.ShouldBe(0);
        Should.Throw<DatabricksResultTooLargeException>(() => budget.Charge(1));
    }
}
