namespace Autheris.Tests.Unit.Databricks;

using System.Globalization;
using System.Net;
using System.Net.Http;
using Apache.Arrow;
using Apache.Arrow.Ipc;
using Apache.Arrow.Types;
using Autheris.Application.Runtime.Budgets;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>The documented ways a link announces the following chunk.</summary>
public enum NextForm
{
    /// <summary>The tutorial form: relative link with a row_offset query, plus the index.</summary>
    LinkWithRowOffsetAndIndex,

    /// <summary>The API reference form: relative link without a query string.</summary>
    LinkOnly,

    /// <summary>Only next_chunk_index.</summary>
    IndexOnly
}

internal sealed record StorageRequest(Uri Uri, IReadOnlyDictionary<string, string> Headers);

/// <summary>Fake cloud storage endpoint of EXTERNAL_LINKS results: records every request (URL and headers) and answers from a router.</summary>
internal sealed class FakeStorageHandler(Func<HttpRequestMessage, HttpResponseMessage> router) : HttpMessageHandler
{
    public List<StorageRequest> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(',', h.Value), StringComparer.OrdinalIgnoreCase);
        lock (Requests)
        {
            Requests.Add(new StorageRequest(request.RequestUri!, headers));
        }

        return Task.FromResult(router(request));
    }
}

/// <summary>Read-only, non-seekable stream over bytes that counts the bytes handed out, to prove a chunk is consumed batch by batch.</summary>
internal sealed class CountingStream(byte[] data) : Stream
{
    private readonly MemoryStream _inner = new(data, writable: false);

    public long BytesRead { get; private set; }

    /// <summary>Not seekable, so <see cref="System.Net.Http.StreamContent"/> sends no Content-Length (like a chunked storage answer).</summary>
    public override bool CanSeek => false;
    public override bool CanRead => true;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Count(_inner.Read(buffer, offset, count));

    public override int Read(Span<byte> buffer) => Count(_inner.Read(buffer));

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Read(buffer.Span));

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.FromResult(Read(buffer, offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private int Count(int read)
    {
        BytesRead += read;
        return read;
    }
}

internal static class DatabricksExternalLinksTestSupport
{
    public const string StorageHost = "acct.dfs.core.windows.net";
    public const string Signature = "sig-PRESIGNED-secret-42";
    public const string EncryptionHeader = "x-ms-encryption-key";

    public static readonly DateTimeOffset Now = new(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);

    public static readonly Schema IdNameSchema = new Schema.Builder()
        .Field(f => f.Name("id").DataType(Int32Type.Default))
        .Field(f => f.Name("name").DataType(StringType.Default))
        .Build();

    public static string StorageUrl(string path, string host = StorageHost, string scheme = "https") =>
        $"{scheme}://{host}/results/{path}?sv=2024-01-01&sig={Signature}";

    public static string ChunkPath(int index) => $"/api/2.0/sql/statements/{StatementId}/result/chunks/{index.ToString(CultureInfo.InvariantCulture)}";

    public static GatewayOptions ExternalOptions(long maxBytes = 1073741824, long maxRows = 10000000, IReadOnlyList<string>? hosts = null, int prefetchChunks = 0) =>
        Options(
            disposition: DatabricksResultDisposition.ExternalLinks,
            externalLinkHosts: hosts ?? [StorageHost],
            maxStreamedBytes: maxBytes,
            maxStreamedRows: maxRows,
            prefetchChunks: prefetchChunks);

    public static FakeTimeProvider Clock() => new(Now);

    public static DatabricksStatementExecutionClient StreamingClient(
        FakeDatabricksHandler databricks,
        HttpMessageHandler storage,
        GatewayOptions options,
        TimeProvider? time = null,
        ILogger<DatabricksStatementExecutionClient>? logger = null,
        GlobalInFlightByteBudget? inFlight = null) =>
        new(
            new HttpClient(databricks),
            Microsoft.Extensions.Options.Options.Create(options),
            Vault(),
            Env("Production"),
            new DatabricksTokenCache(),
            logger,
            time ?? Clock(),
            null,
            new DatabricksExternalLinkFetcher(new HttpClient(storage)),
            inFlight);

    public static DatabricksDbConnection Connection(DatabricksStatementExecutionClient client, GatewayOptions options)
    {
        var connection = new DatabricksDbConnection(client, options.DataSources.Connections["dbx"].Databricks!, "dbx");
        connection.Open();
        return connection;
    }

    /// <summary>One external link JSON object; <paramref name="url"/> defaults to the allowlisted storage URL of chunk <paramref name="chunk"/>.</summary>
    public static string Link(
        int chunk,
        long rows,
        long bytes,
        int? next = null,
        string? url = null,
        DateTimeOffset? expires = null,
        string? headersJson = null,
        NextForm form = NextForm.LinkWithRowOffsetAndIndex) =>
        "{\"chunk_index\":" + chunk.ToString(CultureInfo.InvariantCulture) +
        ",\"row_offset\":0,\"row_count\":" + rows.ToString(CultureInfo.InvariantCulture) +
        ",\"byte_count\":" + bytes.ToString(CultureInfo.InvariantCulture) +
        ",\"external_link\":\"" + (url ?? StorageUrl($"chunk{chunk.ToString(CultureInfo.InvariantCulture)}")) + "\"" +
        ",\"expiration\":\"" + (expires ?? Now.AddMinutes(15)).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture) + "\"" +
        (headersJson is null ? string.Empty : ",\"http_headers\":" + headersJson) +
        NextFields(next, form) +
        "}";

    private static string NextFields(int? next, NextForm form)
    {
        if (next is not { } n)
        {
            return string.Empty;
        }

        var index = ",\"next_chunk_index\":" + n.ToString(CultureInfo.InvariantCulture);
        var link = ",\"next_chunk_internal_link\":\"" + ChunkPath(n);
        return form switch
        {
            NextForm.IndexOnly => index,
            NextForm.LinkOnly => link + "\"",
            _ => index + link + "?row_offset=" + (n * 1000).ToString(CultureInfo.InvariantCulture) + "\""
        };
    }

    public const string IdNameColumns =
        "[{\"name\":\"id\",\"type_name\":\"INT\",\"position\":0},{\"name\":\"name\",\"type_name\":\"STRING\",\"position\":1}]";

    /// <summary>A succeeded EXTERNAL_LINKS statement response with the first links and the manifest totals.</summary>
    public static string SucceededLinks(string? linksJson, long totalRows, long totalBytes, string columnsJson = IdNameColumns) =>
        "{\"statement_id\":\"" + StatementId + "\",\"status\":{\"state\":\"SUCCEEDED\"}," +
        "\"manifest\":{\"format\":\"ARROW_STREAM\",\"total_row_count\":" + totalRows.ToString(CultureInfo.InvariantCulture) +
        ",\"total_byte_count\":" + totalBytes.ToString(CultureInfo.InvariantCulture) + ",\"truncated\":false," +
        "\"schema\":{\"columns\":" + columnsJson + "}}" +
        (linksJson is null ? string.Empty : ",\"result\":{\"external_links\":[" + linksJson + "]}") + "}";

    public static string ChunkLinks(string linkJson) => "{\"external_links\":[" + linkJson + "]}";

    public static RecordBatch IdNameBatch(params (int Id, string? Name)[] rows)
    {
        var ids = new Int32Array.Builder();
        var names = new StringArray.Builder();
        foreach (var (id, name) in rows)
        {
            ids.Append(id);
            if (name is null)
            {
                names.AppendNull();
            }
            else
            {
                names.Append(name);
            }
        }

        return new RecordBatch(IdNameSchema, [ids.Build(), names.Build()], rows.Length);
    }

    /// <summary>An Arrow IPC stream (schema message, the batches, end marker) as Databricks serves one ARROW_STREAM chunk.</summary>
    public static byte[] ArrowChunk(params RecordBatch[] batches)
    {
        using var stream = new MemoryStream();
        using (var writer = new ArrowStreamWriter(stream, batches[0].Schema, leaveOpen: true))
        {
            foreach (var batch in batches)
            {
                writer.WriteRecordBatch(batch);
            }

            writer.WriteEnd();
        }

        foreach (var batch in batches)
        {
            batch.Dispose();
        }

        return stream.ToArray();
    }

    public static HttpResponseMessage Bytes(byte[] body) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };

    /// <summary>Databricks routes of a statement whose result is fetched through EXTERNAL_LINKS.</summary>
    public static FakeDatabricksHandler Databricks(string succeeded, Func<RecordedRequest, HttpResponseMessage?>? more = null) =>
        new(Router(r =>
        {
            if (r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/")
            {
                return Ok(succeeded);
            }

            if (r.Method == HttpMethod.Post && r.Uri.AbsolutePath == $"/api/2.0/sql/statements/{StatementId}/cancel")
            {
                return Ok("{}");
            }

            return more?.Invoke(r);
        }));

    public static bool IsCancel(RecordedRequest r) => r.Uri.AbsolutePath == $"/api/2.0/sql/statements/{StatementId}/cancel";
}
