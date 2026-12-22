namespace Autheris.Infrastructure.Databricks;

using System.Collections.Immutable;
using Apache.Arrow;
using Apache.Arrow.Ipc;

/// <summary>
/// The Arrow record batches of one <c>EXTERNAL_LINKS</c> statement result, fetched chunk by chunk (#2006). At most one chunk
/// download and one record batch are open at a time; the caller disposes each batch it received before asking for the next.
/// Chunk links are walked in strict index order through the validated chunk endpoint of the workspace client, an expired link is
/// refreshed there once (never retried blindly), and the byte and row budgets are charged while reading. Any failure cancels the
/// statement on Databricks, ends the stream and is rethrown without partial data or link text.
/// </summary>
internal sealed class DatabricksResultStream : IAsyncDisposable, IDisposable
{
    /// <summary>A link expiring within this margin is refreshed before it is requested.</summary>
    internal static readonly TimeSpan ExpirationMargin = TimeSpan.FromSeconds(30);

    private readonly DatabricksExternalLinkFetcher _fetcher;
    private readonly IReadOnlyList<string> _allowedHosts;
    private readonly Func<int, CancellationToken, Task<IReadOnlyList<DatabricksExternalLink>>> _fetchChunk;
    private readonly Func<Task> _cancelStatement;
    private readonly TimeProvider _time;
    private readonly TimeSpan _readTimeout;
    private readonly DatabricksByteBudget _bytes;
    private readonly long _maxRows;
    private readonly int _maxChunks;
    private readonly Queue<DatabricksExternalLink> _pending;
    private int _expectedChunk;
    private int? _nextChunk;
    private long _rows;
    private Stream? _body;
    private ArrowStreamReader? _reader;
    private bool _completed;

    internal DatabricksResultStream(
        string statementId,
        ImmutableArray<DatabricksColumn> columns,
        IReadOnlyList<DatabricksExternalLink> firstLinks,
        DatabricksStreamSettings settings,
        DatabricksExternalLinkFetcher fetcher,
        Func<int, CancellationToken, Task<IReadOnlyList<DatabricksExternalLink>>> fetchChunk,
        Func<Task> cancelStatement)
    {
        StatementId = statementId;
        Columns = columns;
        _fetcher = fetcher;
        _allowedHosts = settings.AllowedHosts;
        _fetchChunk = fetchChunk;
        _cancelStatement = cancelStatement;
        _time = settings.Time;
        _readTimeout = settings.Timeout;
        _bytes = new DatabricksByteBudget(settings.MaxBytes);
        _maxRows = settings.MaxRows;
        _maxChunks = settings.MaxChunks;
        _pending = new Queue<DatabricksExternalLink>(firstLinks);
        _completed = firstLinks.Count == 0;
    }

    public string StatementId { get; }

    public ImmutableArray<DatabricksColumn> Columns { get; }

    /// <summary>
    /// The next non-empty record batch, or null at the end of the result. The caller owns and disposes the batch. Fails closed with
    /// <see cref="DatabricksResultTooLargeException"/> when a budget is exceeded and with a timeout error when one read exceeds the command timeout.
    /// </summary>
    public async Task<RecordBatch?> ReadNextBatchAsync(CancellationToken ct)
    {
        // The command timeout bounds the time spent inside one read (chunk download and decoding), and starts anew with every call: the time the
        // consumer needs between two batches is not charged to it. A stalled download still times out; the byte, row and chunk budgets and the
        // caller's token stay in force.
        using var readDeadline = new CancellationTokenSource(_readTimeout, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, readDeadline.Token);
        try
        {
            while (!_completed)
            {
                if (_reader is null && !await OpenNextChunkAsync(linked.Token).ConfigureAwait(false))
                {
                    _completed = true;
                    break;
                }

                var batch = await _reader!.ReadNextRecordBatchAsync(linked.Token).ConfigureAwait(false);
                if (batch is null)
                {
                    CloseChunk();
                    continue;
                }

                if (batch.ColumnCount != Columns.Length)
                {
                    batch.Dispose();
                    throw Protocol("A result chunk does not match the result schema.");
                }

                _rows += batch.Length;
                if (_rows > _maxRows)
                {
                    batch.Dispose();
                    throw new DatabricksResultTooLargeException();
                }

                if (batch.Length == 0)
                {
                    batch.Dispose();
                    continue;
                }

                return batch;
            }

            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            await FailAsync().ConfigureAwait(false);
            if (ex is OperationCanceledException && !ct.IsCancellationRequested)
            {
                throw new DatabricksProviderException(DatabricksErrorCodes.Timeout, "The Databricks result exceeded the command timeout and was cancelled.");
            }

            if (ex is DatabricksProviderException or OperationCanceledException)
            {
                throw;
            }

            // Arrow and stream failures: the type and message are not passed on (they are not needed and must not leak).
            throw Protocol("A result chunk is not a valid Arrow stream.");
        }
    }

    public void Dispose()
    {
        _completed = true;
        CloseChunk();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    internal static DatabricksProviderException Protocol(string message) => new(DatabricksErrorCodes.ProtocolViolation, message);

    private async Task<bool> OpenNextChunkAsync(CancellationToken ct)
    {
        if (_pending.Count == 0)
        {
            if (_nextChunk is not { } next)
            {
                return false;
            }

            _nextChunk = null;
            foreach (var fetched in await _fetchChunk(next, ct).ConfigureAwait(false))
            {
                _pending.Enqueue(fetched);
            }

            if (_pending.Count == 0)
            {
                throw Protocol("A result chunk has no external link.");
            }
        }

        var link = _pending.Dequeue();
        if (link.ChunkIndex != _expectedChunk || _expectedChunk >= _maxChunks)
        {
            throw Protocol("The chunk sequence is invalid.");
        }

        if (link.NextChunkIndex is { } announced && announced != link.ChunkIndex + 1)
        {
            throw Protocol("The chunk sequence is invalid.");
        }

        if (link.ByteCount > _bytes.Remaining || _rows + link.RowCount > _maxRows)
        {
            throw new DatabricksResultTooLargeException();
        }

        link = await RefreshIfExpiredAsync(link, ct).ConfigureAwait(false);
        _expectedChunk++;
        _nextChunk = _pending.Count == 0 ? link.NextChunkIndex : null;
        _body = await _fetcher.OpenAsync(link, _allowedHosts, _bytes, ct).ConfigureAwait(false);
        _reader = new ArrowStreamReader(_body, leaveOpen: true);
        return true;
    }

    private async Task<DatabricksExternalLink> RefreshIfExpiredAsync(DatabricksExternalLink link, CancellationToken ct)
    {
        if (link.Expiration - ExpirationMargin > _time.GetUtcNow())
        {
            return link;
        }

        var refreshed = await _fetchChunk(link.ChunkIndex, ct).ConfigureAwait(false);
        if (refreshed.Count == 0 || refreshed[0] is not { } fresh || fresh.ChunkIndex != link.ChunkIndex)
        {
            throw Protocol("The refreshed external link does not match the requested chunk.");
        }

        if (fresh.Expiration - ExpirationMargin <= _time.GetUtcNow())
        {
            throw Protocol("The external link of a result chunk expired and could not be refreshed.");
        }

        return fresh;
    }

    private void CloseChunk()
    {
        _reader?.Dispose();
        _reader = null;
        _body?.Dispose();
        _body = null;
    }

    private async Task FailAsync()
    {
        var wasOpen = !_completed;
        _completed = true;
        _pending.Clear();
        _nextChunk = null;
        CloseChunk();
        if (wasOpen)
        {
            await _cancelStatement().ConfigureAwait(false);
        }
    }
}

/// <summary>Per-result settings of a <see cref="DatabricksResultStream"/>.</summary>
internal sealed record DatabricksStreamSettings(
    IReadOnlyList<string> AllowedHosts,
    long MaxBytes,
    long MaxRows,
    int MaxChunks,
    TimeSpan Timeout,
    TimeProvider Time);
