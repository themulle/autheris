namespace Autheris.Tests.Unit.Databricks;

using System.Data.Common;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using Autheris.Infrastructure.Databricks;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>Documented response forms of the statement API: chunk links, row totals, query tags and cancellation before the statement id is known.</summary>
public sealed class DatabricksStatementProtocolTests
{
    private static string Cancel => $"/api/2.0/sql/statements/{StatementId}/cancel";

    // ---- chunk links (inline) ----

    [Theory]
    [InlineData("/api/2.0/sql/statements/{id}/result/chunks/1")]
    [InlineData("/api/2.0/sql/statements/{id}/result/chunks/1?row_offset=188416")]
    public async Task Inline_next_link_is_followed_in_both_documented_forms_and_the_path_is_rebuilt(string linkTemplate)
    {
        var link = linkTemplate.Replace("{id}", StatementId, StringComparison.Ordinal);
        var handler = new FakeDatabricksHandler(Router(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/"
            ? Ok(Succeeded(StatementId, """[["1","a"]]""", link, totalRows: 2))
            : r.Uri.AbsolutePath == InlineChunkPath(StatementId, 1) ? Ok("""{"chunk_index":1,"data_array":[["2","b"]]}""") : null));

        var result = await Client(handler).ExecuteAsync(Request(), CancellationToken.None);

        result.Rows.Count.ShouldBe(2);
        handler.Requests.Single(r => r.Uri.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal)).Uri.Query.ShouldBeEmpty();
    }

    [Fact]
    public async Task Inline_next_chunk_index_without_a_link_is_followed()
    {
        var handler = new FakeDatabricksHandler(Router(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/"
            ? Ok(Succeeded(StatementId, """[["1","a"]]""", nextIndex: 1))
            : r.Uri.AbsolutePath == InlineChunkPath(StatementId, 1) ? Ok("""{"chunk_index":1,"data_array":[["2","b"]]}""") : null));

        (await Client(handler).ExecuteAsync(Request(), CancellationToken.None)).Rows.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Inline_link_and_index_that_disagree_are_a_protocol_error()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, """[["1","a"]]""", InlineChunkPath(StatementId, 1), nextIndex: 2))));

        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        handler.Requests.Count(r => r.Uri.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal)).ShouldBe(0);
    }

    [Theory]
    [InlineData("?row_offset=")]
    [InlineData("?row_offset=abc")]
    [InlineData("?row_offset=1&token=x")]
    [InlineData("?token=x")]
    [InlineData("?row_offset=1#frag")]
    [InlineData("?row_offset=-1")]
    [InlineData("?ROW_OFFSET=1")]
    [InlineData("?row_offset=1?row_offset=2")]
    public async Task Inline_link_with_any_other_query_is_rejected(string query)
    {
        var link = InlineChunkPath(StatementId, 1) + query;
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, """[["1","a"]]""", link))));

        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        handler.Requests.Count(r => r.Uri.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal)).ShouldBe(0);
    }

    // ---- row totals (inline) ----

    [Fact]
    public async Task Inline_result_with_fewer_rows_than_announced_is_a_protocol_error()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, """[["1","a"]]""", totalRows: 2))));

        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
    }

    [Fact]
    public async Task Inline_result_with_announced_rows_but_no_result_is_a_protocol_error()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(
            "{\"statement_id\":\"" + StatementId + "\",\"status\":{\"state\":\"SUCCEEDED\"},\"manifest\":{\"total_row_count\":3,\"schema\":{\"columns\":[]}}}")));

        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
    }

    [Fact]
    public async Task Inline_result_matching_the_announced_total_and_an_empty_result_succeed()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, """[["1","a"],["2","b"]]""", totalRows: 2))));
        (await Client(handler).ExecuteAsync(Request(), CancellationToken.None)).Rows.Count.ShouldBe(2);

        var empty = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, "[]", totalRows: 0))));
        (await Client(empty).ExecuteAsync(Request(), CancellationToken.None)).Rows.Count.ShouldBe(0);
    }

    [Fact]
    public async Task Truncated_inline_result_still_reports_the_size_error()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, """[["1","a"]]""", truncated: true, totalRows: 5))));

        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));

        ex.ShouldBeOfType<DatabricksResultTooLargeException>();
    }

    // ---- external links ----

    private static async Task<List<string>> ReadAllAsync(DbDataReader reader)
    {
        var rows = new List<string>();
        while (await reader.ReadAsync())
        {
            rows.Add($"{reader.GetValue(0)}|{(reader.IsDBNull(1) ? "<null>" : reader.GetString(1))}");
        }

        return rows;
    }

    private static async Task<(List<string> Rows, FakeDatabricksHandler Databricks)> ReadTwoChunksAsync(NextForm form, int prefetch, long announcedRows = 3)
    {
        var chunk0 = ArrowChunk(IdNameBatch((1, "a"), (2, "b")));
        var chunk1 = ArrowChunk(IdNameBatch((3, "c")));
        var databricks = Databricks(
            SucceededLinks(Link(0, 2, chunk0.Length, next: 1, form: form), announcedRows, chunk0.Length + chunk1.Length),
            r => r.Uri.AbsolutePath == ChunkPath(1) ? Ok(ChunkLinks(Link(1, 1, chunk1.Length))) : null);
        var storage = new FakeStorageHandler(r => Bytes(r.RequestUri!.AbsolutePath == "/results/chunk0" ? chunk0 : chunk1));
        var options = ExternalOptions(prefetchChunks: prefetch);
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";
        await using var reader = await command.ExecuteReaderAsync();
        return (await ReadAllAsync(reader), databricks);
    }

    [Theory]
    [InlineData(NextForm.LinkWithRowOffsetAndIndex, 0)]
    [InlineData(NextForm.LinkOnly, 0)]
    [InlineData(NextForm.IndexOnly, 0)]
    [InlineData(NextForm.LinkWithRowOffsetAndIndex, 2)]
    [InlineData(NextForm.LinkOnly, 2)]
    [InlineData(NextForm.IndexOnly, 2)]
    public async Task External_next_chunk_is_followed_in_every_documented_form(NextForm form, int prefetch)
    {
        var (rows, databricks) = await ReadTwoChunksAsync(form, prefetch);

        rows.ShouldBe(["1|a", "2|b", "3|c"]);
        databricks.Requests.Where(r => r.Uri.AbsolutePath.Contains("/chunks/", StringComparison.Ordinal)).ShouldAllBe(r => r.Uri.Query == string.Empty);
    }

    [Fact]
    public async Task External_link_and_index_that_disagree_are_a_protocol_error()
    {
        var chunk0 = ArrowChunk(IdNameBatch((1, "a")));
        var link = Link(0, 1, chunk0.Length, next: 1, form: NextForm.LinkOnly)
            .Replace("\"next_chunk_internal_link\"", "\"next_chunk_index\":2,\"next_chunk_internal_link\"", StringComparison.Ordinal);
        var databricks = Databricks(SucceededLinks(link, 1, chunk0.Length));
        var options = ExternalOptions();

        var ex = await CaptureAsync(async () =>
        {
            await using var connection = Connection(StreamingClient(databricks, new FakeStorageHandler(_ => Bytes(chunk0)), options), options);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT id, name FROM t";
            await using var reader = await command.ExecuteReaderAsync();
            await ReadAllAsync(reader);
        });

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public async Task External_result_with_fewer_rows_than_announced_is_a_protocol_error(int prefetch)
    {
        var ex = await CaptureAsync(() => ReadTwoChunksAsync(NextForm.LinkOnly, prefetch, announcedRows: 4));

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
    }

    [Fact]
    public async Task External_result_with_announced_rows_but_no_link_is_a_protocol_error()
    {
        var databricks = Databricks(SucceededLinks(null, 3, 100));
        var options = ExternalOptions();

        var ex = await CaptureAsync(async () =>
        {
            await using var connection = Connection(StreamingClient(databricks, new FakeStorageHandler(_ => throw new InvalidOperationException()), options), options);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT id, name FROM t";
            await using var reader = await command.ExecuteReaderAsync();
            await ReadAllAsync(reader);
        });

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
    }

    [Fact]
    public async Task External_result_over_the_row_limit_is_still_rejected_as_too_large()
    {
        var chunk0 = ArrowChunk(IdNameBatch((1, "a"), (2, "b")));
        var databricks = Databricks(SucceededLinks(Link(0, 2, chunk0.Length), 2, chunk0.Length));
        var options = ExternalOptions(maxRows: 1);

        var ex = await CaptureAsync(async () =>
        {
            await using var connection = Connection(StreamingClient(databricks, new FakeStorageHandler(_ => Bytes(chunk0)), options), options);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT id, name FROM t";
            await using var reader = await command.ExecuteReaderAsync();
            await ReadAllAsync(reader);
        });

        ex.ShouldBeOfType<DatabricksResultTooLargeException>();
    }

    // ---- query tags ----

    [Fact]
    public async Task Query_tags_are_sent_as_an_array_of_key_value_objects_capped_at_twenty()
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok(Succeeded(StatementId, "[]"))));
        var tags = Enumerable.Range(0, 25).ToDictionary(i => $"k{i:00}", i => $"v{i}");
        var request = Request() with { QueryTags = tags, Delegation = new Autheris.Domain.Connectors.DelegationContext(CorrelationId: "corr-1") };

        await Client(handler).ExecuteAsync(request, CancellationToken.None);

        using var doc = JsonDocument.Parse(handler.Requests.Single(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/").Body);
        var array = doc.RootElement.GetProperty("query_tags");
        array.ValueKind.ShouldBe(JsonValueKind.Array);
        array.GetArrayLength().ShouldBe(20);
        array.EnumerateArray().ShouldAllBe(t => t.GetProperty("key").ValueKind == JsonValueKind.String && t.GetProperty("value").ValueKind == JsonValueKind.String);
        array[0].GetProperty("key").GetString().ShouldBe("k00");
    }

    // ---- cancellation before the statement id is known ----

    private sealed class GatedPostHandler(TaskCompletionSource<string> postAnswer) : HttpMessageHandler
    {
        public List<(HttpMethod Method, string Path)> Seen { get; } = [];

        public TaskCompletionSource Cancelled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource PostArrived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            lock (Seen)
            {
                Seen.Add((request.Method, path));
            }

            if (path == "/oidc/v1/token")
            {
                return TokenOk();
            }

            if (path == "/api/2.0/sql/statements/")
            {
                PostArrived.TrySetResult();
                return Ok(await postAnswer.Task.WaitAsync(cancellationToken));
            }

            if (path == Cancel)
            {
                Cancelled.TrySetResult();
                return Ok("{}");
            }

            return Json(HttpStatusCode.NotFound, "{}");
        }
    }

    [Fact]
    public async Task Cancel_during_the_first_synchronous_wait_releases_the_caller_and_cancels_the_started_statement()
    {
        var answer = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var gated = new GatedPostHandler(answer);
        var client = Client(new FakeDatabricksHandler(_ => throw new InvalidOperationException()), outer: gated);
        using var cts = new CancellationTokenSource();

        var run = client.ExecuteAsync(Request(), cts.Token);
        await gated.PostArrived.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cts.Cancel();

        await Should.ThrowAsync<OperationCanceledException>(() => run).WaitAsync(TimeSpan.FromSeconds(10));
        gated.Seen.ShouldNotContain(x => x.Path == Cancel);

        answer.SetResult(State(StatementId, "RUNNING"));
        await gated.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Cancel_during_the_first_wait_does_not_cancel_a_statement_that_already_finished()
    {
        var answer = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var gated = new GatedPostHandler(answer);
        var client = Client(new FakeDatabricksHandler(_ => throw new InvalidOperationException()), outer: gated);
        using var cts = new CancellationTokenSource();

        var run = client.ExecuteAsync(Request(), cts.Token);
        await gated.PostArrived.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cts.Cancel();
        await Should.ThrowAsync<OperationCanceledException>(() => run);
        answer.SetResult(Succeeded(StatementId, "[]"));

        // A negative: the cancel call must not arrive, so wait for it on its signal for a bounded time.
        await Should.ThrowAsync<TimeoutException>(() => gated.Cancelled.Task.WaitAsync(TimeSpan.FromMilliseconds(300)));
        gated.Seen.ShouldNotContain(x => x.Path == Cancel);
    }

    private sealed class InstantPostHandler : HttpMessageHandler
    {
        private int _answered;
        private int _cancelled;

        public int Answered => Volatile.Read(ref _answered);

        public int Cancelled => Volatile.Read(ref _cancelled);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == "/oidc/v1/token")
            {
                return Task.FromResult(TokenOk());
            }

            if (path == "/api/2.0/sql/statements/")
            {
                Interlocked.Increment(ref _answered);
                return Task.FromResult(Ok(State(StatementId, "RUNNING")));
            }

            if (path == Cancel)
            {
                Interlocked.Increment(ref _cancelled);
                return Task.FromResult(Ok("{}"));
            }

            return Task.FromResult(Ok(State(StatementId, "RUNNING")));
        }
    }

    [Fact]
    public async Task A_caller_that_gives_up_at_any_moment_leaves_no_started_statement_running()
    {
        var handler = new InstantPostHandler();
        var client = Client(new FakeDatabricksHandler(_ => throw new InvalidOperationException()), outer: handler);

        for (var i = 0; i < 150; i++)
        {
            using var cts = new CancellationTokenSource();
            var run = client.ExecuteAsync(Request(), cts.Token);
            for (var spin = i % 25; spin > 0; spin--)
            {
                await Task.Yield();
            }

            cts.Cancel();
            await Should.ThrowAsync<OperationCanceledException>(() => run).WaitAsync(TimeSpan.FromSeconds(10));
        }

        await Autheris.Tests.Common.WaitHelper.WaitUntil(() => handler.Cancelled >= handler.Answered, TimeSpan.FromSeconds(15));

        handler.Cancelled.ShouldBe(handler.Answered);
    }
}
