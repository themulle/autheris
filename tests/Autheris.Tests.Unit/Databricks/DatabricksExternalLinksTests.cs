namespace Autheris.Tests.Unit.Databricks;

using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using System.Net.Http;
using System.Text.Json;
using Apache.Arrow;
using Apache.Arrow.Types;
using Autheris.Infrastructure.Databricks;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>#2006: opt-in EXTERNAL_LINKS + ARROW_STREAM results streamed chunk by chunk (HTTP fakes for workspace and storage).</summary>
public sealed class DatabricksExternalLinksTests
{
    private static async Task<List<string>> ReadAllAsync(DbDataReader reader)
    {
        var rows = new List<string>();
        while (await reader.ReadAsync())
        {
            rows.Add($"{reader.GetValue(0)}|{(reader.IsDBNull(1) ? "<null>" : reader.GetString(1))}");
        }

        return rows;
    }

    [Fact]
    public async Task Opted_in_reader_requests_external_links_with_arrow_and_the_streamed_byte_budget()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var databricks = Databricks(SucceededLinks(Link(0, 1, chunk.Length), 1, chunk.Length));
        var storage = new FakeStorageHandler(_ => Bytes(chunk));
        var options = ExternalOptions(maxBytes: 5_000_000);
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = await command.ExecuteReaderAsync();

        (await ReadAllAsync(reader)).ShouldBe(["1|a"]);
        var body = JsonDocument.Parse(databricks.Requests.Single(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/").Body).RootElement;
        body.GetProperty("disposition").GetString().ShouldBe("EXTERNAL_LINKS");
        body.GetProperty("format").GetString().ShouldBe("ARROW_STREAM");
        body.GetProperty("byte_limit").GetInt64().ShouldBe(5_000_000);
    }

    [Fact]
    public async Task Default_disposition_stays_inline_even_with_a_download_client()
    {
        var databricks = new FakeDatabricksHandler(Router(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/"
            ? Ok(Succeeded(StatementId, """[["1","a"]]"""))
            : null));
        var storage = new FakeStorageHandler(_ => throw new InvalidOperationException("no storage request expected"));
        var options = Options();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = await command.ExecuteReaderAsync();

        reader.ShouldBeOfType<DatabricksDataReader>();
        (await ReadAllAsync(reader)).ShouldBe(["1|a"]);
        JsonDocument.Parse(databricks.Requests.Single(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/").Body).RootElement.GetProperty("disposition").GetString().ShouldBe("INLINE");
        storage.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Scalar_commands_stay_inline_when_external_links_are_configured()
    {
        var databricks = new FakeDatabricksHandler(Router(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/"
            ? Ok(Succeeded(StatementId, """[["7","x"]]"""))
            : null));
        var storage = new FakeStorageHandler(_ => throw new InvalidOperationException("no storage request expected"));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM t";

        (await command.ExecuteScalarAsync()).ShouldBe(7);

        JsonDocument.Parse(databricks.Requests.Single(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/").Body).RootElement.GetProperty("disposition").GetString().ShouldBe("INLINE");
    }

    [Fact]
    public async Task Multi_chunk_result_is_streamed_across_batches_and_chunks_in_order()
    {
        var chunk0 = ArrowChunk(IdNameBatch((1, "a"), (2, null)), IdNameBatch((3, "c")));
        var chunk1 = ArrowChunk(IdNameBatch((4, "d")));
        var chunk2 = ArrowChunk(IdNameBatch((5, "e"), (6, "f")));
        var total = chunk0.Length + chunk1.Length + chunk2.Length;
        var databricks = Databricks(
            SucceededLinks(Link(0, 3, chunk0.Length, next: 1), 6, total),
            r => r.Uri.AbsolutePath == ChunkPath(1) ? Ok(ChunkLinks(Link(1, 1, chunk1.Length, next: 2)))
               : r.Uri.AbsolutePath == ChunkPath(2) ? Ok(ChunkLinks(Link(2, 2, chunk2.Length)))
               : null);
        var storage = new FakeStorageHandler(r => Bytes(r.RequestUri!.AbsolutePath switch
        {
            "/results/chunk0" => chunk0,
            "/results/chunk1" => chunk1,
            _ => chunk2
        }));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = await command.ExecuteReaderAsync();

        reader.HasRows.ShouldBeTrue();
        (await ReadAllAsync(reader)).ShouldBe(["1|a", "2|<null>", "3|c", "4|d", "5|e", "6|f"]);
        storage.Requests.Select(r => r.Uri.AbsolutePath).ShouldBe(["/results/chunk0", "/results/chunk1", "/results/chunk2"]);
        databricks.Requests.Where(r => r.Uri.AbsolutePath.Contains("/result/chunks/", StringComparison.Ordinal)).Select(r => r.Uri.AbsolutePath).ShouldBe([ChunkPath(1), ChunkPath(2)]);
        databricks.Requests.ShouldAllBe(r => r.Uri.Host == Host);
    }

    [Fact]
    public async Task Synchronous_read_and_empty_results_work()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")), IdNameBatch((2, "b")));
        var databricks = Databricks(SucceededLinks(Link(0, 2, chunk.Length), 2, chunk.Length));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, new FakeStorageHandler(_ => Bytes(chunk)), options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";
        await using (var reader = await command.ExecuteReaderAsync())
        {
            reader.Read().ShouldBeTrue();
            reader.Read().ShouldBeTrue();
            reader.GetInt32(0).ShouldBe(2);
            reader.Read().ShouldBeFalse();
            reader.Read().ShouldBeFalse();
        }

        var empty = Databricks(SucceededLinks(null, 0, 0));
        await using var emptyConnection = Connection(StreamingClient(empty, new FakeStorageHandler(_ => throw new InvalidOperationException()), options), options);
        await using var emptyCommand = emptyConnection.CreateCommand();
        emptyCommand.CommandText = "SELECT id, name FROM t WHERE 1 = 0";
        await using var emptyReader = await emptyCommand.ExecuteReaderAsync();
        emptyReader.HasRows.ShouldBeFalse();
        emptyReader.FieldCount.ShouldBe(2);
        (await emptyReader.ReadAsync()).ShouldBeFalse();
    }

    [Fact]
    public async Task Expired_link_is_refreshed_through_the_chunk_endpoint_before_download()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var refreshedUrl = StorageUrl("chunk0-refreshed");
        var databricks = Databricks(
            SucceededLinks(Link(0, 1, chunk.Length, expires: Now.AddSeconds(10)), 1, chunk.Length),
            r => r.Uri.AbsolutePath == ChunkPath(0) ? Ok(ChunkLinks(Link(0, 1, chunk.Length, url: refreshedUrl))) : null);
        var storage = new FakeStorageHandler(_ => Bytes(chunk));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = await command.ExecuteReaderAsync();

        (await ReadAllAsync(reader)).ShouldBe(["1|a"]);
        storage.Requests.Single().Uri.AbsolutePath.ShouldBe("/results/chunk0-refreshed");
        databricks.Requests.Count(r => r.Uri.AbsolutePath == ChunkPath(0)).ShouldBe(1);
    }

    [Fact]
    public async Task Link_that_is_still_expired_after_one_refresh_fails_without_another_retry()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var databricks = Databricks(
            SucceededLinks(Link(0, 1, chunk.Length, expires: Now.AddSeconds(-5)), 1, chunk.Length),
            r => r.Uri.AbsolutePath == ChunkPath(0) ? Ok(ChunkLinks(Link(0, 1, chunk.Length, expires: Now.AddSeconds(-1)))) : null);
        var storage = new FakeStorageHandler(_ => Bytes(chunk));
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        var ex = await CaptureAsync(() => command.ExecuteReaderAsync());

        ex.ShouldBeOfType<DatabricksProviderException>().Code.ShouldBe(DatabricksErrorCodes.ProtocolViolation);
        storage.Requests.ShouldBeEmpty();
        databricks.Requests.Count(r => r.Uri.AbsolutePath == ChunkPath(0)).ShouldBe(1);
    }

    [Fact]
    public async Task Reader_holds_one_batch_and_reads_a_chunk_only_as_far_as_consumed()
    {
        var batches = Enumerable.Range(0, 20).Select(i => IdNameBatch((i, new string('x', 200)))).ToArray();
        var chunk = ArrowChunk(batches);
        var body = new CountingStream(chunk);
        var databricks = Databricks(SucceededLinks(Link(0, 20, chunk.Length), 20, chunk.Length));
        var storage = new FakeStorageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(body, 64) });
        var options = ExternalOptions();
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = (DatabricksStreamingDataReader)await command.ExecuteReaderAsync();

        (await reader.ReadAsync()).ShouldBeTrue();
        reader.HeldBatchCount.ShouldBe(1);
        body.BytesRead.ShouldBeLessThan(chunk.Length / 4);
        var seen = 1;
        while (await reader.ReadAsync())
        {
            reader.HeldBatchCount.ShouldBe(1);
            seen++;
        }

        seen.ShouldBe(20);
        reader.HeldBatchCount.ShouldBe(0);
        body.BytesRead.ShouldBe(chunk.Length);
    }

    [Fact]
    public async Task Command_timeout_does_not_count_the_time_the_consumer_needs_between_batches()
    {
        var batches = Enumerable.Range(0, 5).Select(i => IdNameBatch((i, "x"))).ToArray();
        var chunk = ArrowChunk(batches);
        var databricks = Databricks(SucceededLinks(Link(0, 5, chunk.Length), 5, chunk.Length));
        var storage = new FakeStorageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(new CountingStream(chunk), 64) });
        var options = ExternalOptions();
        var clock = Clock();
        await using var connection = Connection(StreamingClient(databricks, storage, options, clock), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        await using var reader = (DatabricksStreamingDataReader)await command.ExecuteReaderAsync();

        var seen = 0;
        while (await reader.ReadAsync())
        {
            seen++;
            // a slow consumer: far longer than the 30 s command timeout passes between two reads
            clock.Advance(TimeSpan.FromMinutes(5));
        }

        seen.ShouldBe(5);
    }

    [Fact]
    public async Task A_stalled_chunk_download_still_times_out()
    {
        var chunk = ArrowChunk(IdNameBatch((1, "a")));
        var databricks = Databricks(SucceededLinks(Link(0, 1, chunk.Length), 1, chunk.Length));
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var storage = new FakeStorageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StreamContent(new StalledStream(started), 64) });
        var options = ExternalOptions();
        var clock = Clock();
        await using var connection = Connection(StreamingClient(databricks, storage, options, clock), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";

        // the first batch is read while the reader is created
        var execute = command.ExecuteReaderAsync();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(30));
        clock.Advance(TimeSpan.FromSeconds(31));

        await Should.ThrowAsync<Exception>(() => execute).WaitAsync(TimeSpan.FromSeconds(30));
    }

    private sealed class StalledStream(TaskCompletionSource started) : Stream
    {
        public override bool CanSeek => false;
        public override bool CanRead => true;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            started.TrySetResult();
            await new TaskCompletionSource().Task.WaitAsync(cancellationToken);
            return 0;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Arrow_values_types_and_schema_match_the_inline_reader()
    {
        const string columns =
            "[{\"name\":\"b\",\"type_name\":\"BOOLEAN\"},{\"name\":\"y\",\"type_name\":\"BYTE\"},{\"name\":\"s\",\"type_name\":\"SHORT\"}," +
            "{\"name\":\"i\",\"type_name\":\"INT\"},{\"name\":\"l\",\"type_name\":\"LONG\"},{\"name\":\"f\",\"type_name\":\"FLOAT\"}," +
            "{\"name\":\"d\",\"type_name\":\"DOUBLE\"},{\"name\":\"m\",\"type_name\":\"DECIMAL\",\"type_precision\":10,\"type_scale\":2}," +
            "{\"name\":\"w\",\"type_name\":\"DECIMAL\",\"type_precision\":38,\"type_scale\":2},{\"name\":\"dt\",\"type_name\":\"DATE\"}," +
            "{\"name\":\"ts\",\"type_name\":\"TIMESTAMP\"},{\"name\":\"ntz\",\"type_name\":\"TIMESTAMP_NTZ\"}," +
            "{\"name\":\"str\",\"type_name\":\"STRING\"},{\"name\":\"bin\",\"type_name\":\"BINARY\"},{\"name\":\"n\",\"type_name\":\"INT\"}]";
        const string inlineRow =
            "[[\"true\",\"1\",\"2\",\"3\",\"4\",\"1.5\",\"2.25\",\"12.34\",\"123456789012345678901234567890.12\",\"2024-05-06\"," +
            "\"2024-05-06T07:08:09.123Z\",\"2024-05-06T07:08:09.123\",\"abc\",\"AQID\",null]]";
        var inlineJson = Succeeded(StatementId, inlineRow).Replace(
            "[{\"name\":\"id\",\"type_name\":\"INT\",\"position\":0},{\"name\":\"name\",\"type_name\":\"STRING\",\"position\":1}]", columns, StringComparison.Ordinal);
        var chunk = ArrowChunk(ParityBatch());

        var inlineValues = await ReadSingleRowAsync(new FakeDatabricksHandler(Router(r => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/" ? Ok(inlineJson) : null)), null, Options());
        var streamedValues = await ReadSingleRowAsync(Databricks(SucceededLinks(Link(0, 1, chunk.Length), 1, chunk.Length, columns)), chunk, ExternalOptions());

        streamedValues.Types.ShouldBe(inlineValues.Types);
        streamedValues.Schema.ShouldBe(inlineValues.Schema);
        streamedValues.Values.ShouldBe(inlineValues.Values);
        streamedValues.Values[10].ShouldBeOfType<DateTimeOffset>();
        streamedValues.Values[14].ShouldBe(DBNull.Value);
    }

    private static async Task<(object[] Values, Type[] Types, string[] Schema)> ReadSingleRowAsync(FakeDatabricksHandler databricks, byte[]? chunk, Autheris.Domain.Options.GatewayOptions options)
    {
        var storage = new FakeStorageHandler(_ => Bytes(chunk!));
        await using var connection = Connection(StreamingClient(databricks, storage, options), options);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM t";
        await using var reader = await command.ExecuteReaderAsync();
        (await reader.ReadAsync()).ShouldBeTrue();
        var values = new object[reader.FieldCount];
        reader.GetValues(values);
        var types = Enumerable.Range(0, reader.FieldCount).Select(reader.GetFieldType).ToArray();
        var schema = reader.GetColumnSchema()
            .Select(c => $"{c.ColumnName}:{c.ColumnOrdinal}:{c.DataType}:{c.DataTypeName}:{c.NumericPrecision}:{c.NumericScale}:{c.AllowDBNull}")
            .ToArray();
        (await reader.ReadAsync()).ShouldBeFalse();
        return (values, types, schema);
    }

    private static RecordBatch ParityBatch()
    {
        var wide = new Decimal128Type(38, 2);
        var schema = new Schema.Builder()
            .Field(f => f.Name("b").DataType(BooleanType.Default))
            .Field(f => f.Name("y").DataType(Int8Type.Default))
            .Field(f => f.Name("s").DataType(Int16Type.Default))
            .Field(f => f.Name("i").DataType(Int32Type.Default))
            .Field(f => f.Name("l").DataType(Int64Type.Default))
            .Field(f => f.Name("f").DataType(FloatType.Default))
            .Field(f => f.Name("d").DataType(DoubleType.Default))
            .Field(f => f.Name("m").DataType(new Decimal128Type(10, 2)))
            .Field(f => f.Name("w").DataType(wide))
            .Field(f => f.Name("dt").DataType(Date32Type.Default))
            .Field(f => f.Name("ts").DataType(new TimestampType(TimeUnit.Microsecond, "Etc/UTC")))
            .Field(f => f.Name("ntz").DataType(new TimestampType(TimeUnit.Microsecond, (string?)null)))
            .Field(f => f.Name("str").DataType(StringType.Default))
            .Field(f => f.Name("bin").DataType(BinaryType.Default))
            .Field(f => f.Name("n").DataType(Int32Type.Default))
            .Build();
        IArrowArray[] arrays =
        [
            new BooleanArray.Builder().Append(true).Build(),
            new Int8Array.Builder().Append(1).Build(),
            new Int16Array.Builder().Append(2).Build(),
            new Int32Array.Builder().Append(3).Build(),
            new Int64Array.Builder().Append(4).Build(),
            new FloatArray.Builder().Append(1.5f).Build(),
            new DoubleArray.Builder().Append(2.25).Build(),
            new Decimal128Array.Builder(new Decimal128Type(10, 2)).Append(12.34m).Build(),
            new Decimal128Array.Builder(wide).Append(SqlDecimal.Parse("123456789012345678901234567890.12")).Build(),
            new Date32Array.Builder().Append(new DateTime(2024, 5, 6, 0, 0, 0, DateTimeKind.Unspecified)).Build(),
            new TimestampArray.Builder(new TimestampType(TimeUnit.Microsecond, "Etc/UTC")).Append(new DateTimeOffset(2024, 5, 6, 7, 8, 9, 123, TimeSpan.Zero)).Build(),
            new TimestampArray.Builder(new TimestampType(TimeUnit.Microsecond, (string?)null)).Append(new DateTimeOffset(2024, 5, 6, 7, 8, 9, 123, TimeSpan.Zero)).Build(),
            new StringArray.Builder().Append("abc").Build(),
            new BinaryArray.Builder().Append([1, 2, 3]).Build(),
            new Int32Array.Builder().AppendNull().Build()
        ];
        return new RecordBatch(schema, arrays, 1);
    }
}
