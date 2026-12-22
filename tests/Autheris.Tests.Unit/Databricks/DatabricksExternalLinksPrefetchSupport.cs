namespace Autheris.Tests.Unit.Databricks;

using System.Collections.Concurrent;
using System.Data.Common;
using System.Net;
using System.Net.Http;
using Autheris.Application.Runtime.Budgets;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using static Autheris.Tests.Unit.Databricks.DatabricksExternalLinksTestSupport;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>A multi-chunk EXTERNAL_LINKS result served by fakes; storage answers are produced by <see cref="Storage"/> per chunk.</summary>
internal sealed class ChunkedResult
{
    public ChunkedResult(int chunkCount, Func<int, CancellationToken, Task<HttpResponseMessage?>>? storageOverride = null, Func<int, int, DateTimeOffset>? expiry = null)
    {
        ChunkCount = chunkCount;
        Chunks = Enumerable.Range(0, chunkCount)
            .Select(i => ArrowChunk(IdNameBatch((i * 2, $"n{i}a"), (i * 2 + 1, $"n{i}b"))))
            .ToArray();
        ExpectedRows = Enumerable.Range(0, chunkCount).SelectMany(i => new[] { $"{i * 2}|n{i}a", $"{i * 2 + 1}|n{i}b" }).ToList();
        var total = Chunks.Sum(c => (long)c.Length);
        var linkCalls = new int[chunkCount];
        string LinkOf(int i) => Link(i, 2, Chunks[i].Length, next: i + 1 < chunkCount ? i + 1 : null, expires: expiry?.Invoke(i, Interlocked.Increment(ref linkCalls[i])));
        Databricks = DatabricksExternalLinksTestSupport.Databricks(
            SucceededLinks(LinkOf(0), chunkCount * 2L, total),
            r =>
            {
                const string prefix = $"/api/2.0/sql/statements/{StatementId}/result/chunks/";
                if (r.Uri.AbsolutePath.StartsWith(prefix, StringComparison.Ordinal) &&
                    int.TryParse(r.Uri.AbsolutePath[prefix.Length..], out var index) && index < chunkCount)
                {
                    return Ok(ChunkLinks(LinkOf(index)));
                }

                return null;
            });
        StorageHandler = new FakeHttpMessageHandler(async (request, ct) =>
        {
            var index = int.Parse(request.RequestUri!.AbsolutePath["/results/chunk".Length..], System.Globalization.CultureInfo.InvariantCulture);
            Started.Enqueue(index);
            var now = Interlocked.Increment(ref _concurrent);
            int seen;
            while ((seen = Volatile.Read(ref _maxConcurrent)) < now && Interlocked.CompareExchange(ref _maxConcurrent, now, seen) != seen)
            {
            }

            try
            {
                if (storageOverride is not null && await storageOverride(index, ct) is { } custom)
                {
                    return custom;
                }

                if (Latency > TimeSpan.Zero)
                {
                    // artificial storage latency: waits for the full latency unless the request is cancelled
                    using var latency = new SemaphoreSlim(0);
                    await latency.WaitAsync(Latency, ct);
                }

                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new EofSignalStream(Chunks[index], () => Interlocked.Increment(ref _completed))) };
            }
            finally
            {
                Interlocked.Decrement(ref _concurrent);
            }
        });
    }

    private int _completed;
    private int _concurrent;
    private int _maxConcurrent;

    public int ChunkCount { get; }
    public byte[][] Chunks { get; }
    public List<string> ExpectedRows { get; }
    public FakeDatabricksHandler Databricks { get; }
    public HttpMessageHandler StorageHandler { get; }
    public ConcurrentQueue<int> Started { get; } = [];
    public TimeSpan Latency { get; init; }
    /// <summary>Bodies whose end the downloader has read.</summary>
    public int CompletedDownloads => Volatile.Read(ref _completed);
    public int MaxConcurrentDownloads => Volatile.Read(ref _maxConcurrent);
    public int CancelRequests => Databricks.Requests.Count(IsCancel);
    public int ChunkLinkRequests(int index) => Databricks.Requests.Count(r => r.Uri.AbsolutePath == ChunkPath(index));

    public async Task<DbDataReader> OpenAsync(int prefetch, FakeTimeProvider? clock = null, GlobalInFlightByteBudget? inFlight = null, long maxBytes = 1073741824, CancellationToken ct = default)
    {
        var options = ExternalOptions(maxBytes: maxBytes, prefetchChunks: prefetch);
        var client = new DatabricksStatementExecutionClient(
            new HttpClient(Databricks),
            Microsoft.Extensions.Options.Options.Create(options),
            Vault(),
            Env("Production"),
            new DatabricksTokenCache(),
            null,
            clock ?? Clock(),
            null,
            new DatabricksExternalLinkFetcher(new HttpClient(StorageHandler)),
            inFlight);
        var connection = Connection(client, options);
        var command = connection.CreateCommand();
        command.CommandText = "SELECT id, name FROM t";
        return await command.ExecuteReaderAsync(ct);
    }

    public static async Task<List<string>> ReadAllAsync(DbDataReader reader)
    {
        var rows = new List<string>();
        while (await reader.ReadAsync())
        {
            rows.Add($"{reader.GetValue(0)}|{reader.GetString(1)}");
        }

        return rows;
    }
}

/// <summary>Body stream that reports once its end was read.</summary>
internal sealed class EofSignalStream(byte[] data, Action onEnd) : MemoryStream(data, writable: false)
{
    public override int Read(Span<byte> buffer)
    {
        var n = base.Read(buffer);
        if (n == 0 && buffer.Length > 0)
        {
            onEnd();
        }

        return n;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Read(buffer.Span));
}

/// <summary>Read-only stream that never delivers data until cancelled.</summary>
internal sealed class NeverEndingStream(TaskCompletionSource started) : Stream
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

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>Body stream that delivers its data in equal parts and reports before each part, for example to advance a fake clock.</summary>
internal sealed class SteadyStream(byte[] data, int parts, Action beforePart) : MemoryStream(data, writable: false)
{
    private readonly int _part = (data.Length + parts - 1) / parts;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await Task.Yield();
        if (Position < Length)
        {
            beforePart();
            cancellationToken.ThrowIfCancellationRequested();
        }

        return base.Read(buffer.Span[..Math.Min(buffer.Length, _part)]);
    }
}
