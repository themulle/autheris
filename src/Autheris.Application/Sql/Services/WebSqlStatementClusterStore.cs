namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options.DataSources;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

public sealed record WebSqlStatementCancelSignal(string StatementId, string OwnerSid);

/// <summary>
/// The metadata of a WebSQL statement shared across replicas. It never carries result rows: <see cref="StatementExecutionStatus.Data"/>
/// is always <see langword="null"/> and <see cref="RowCount"/> tells how many rows the owning replica holds.
/// </summary>
public sealed record WebSqlStatementClusterRecord(
    string StatementId,
    string OwnerSid,
    DataSourceTransportFlags Ingress,
    IReadOnlyList<string> SourceNames,
    StatementExecutionStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? CompletedAtUtc = null,
    int RowCount = 0);

/// <summary>
/// Persists WebSQL statement metadata (state, owner, columns, timing, failure) and cross-replica cancel signals in
/// <see cref="IDistributedClusterStateProvider"/>. Result rows stay in the memory of the replica that ran the statement: they are
/// stripped before the record is written, so neither the shared store nor the in-memory provider ever holds result values.
/// </summary>
public sealed class WebSqlStatementClusterStore
{
    internal const string CancelChannel = "websql:stmt:cancel";

    /// <summary>Error code of a poll that reaches a replica other than the one holding the statement's result rows.</summary>
    public const string ResultNodeLocalCode = "WEBSQL_RESULT_NODE_LOCAL";

    /// <summary>Fixed message of <see cref="ResultNodeLocalCode"/>.</summary>
    public const string ResultNodeLocalMessage =
        "The statement result is held by the gateway node that ran it. Route the client to that node (session affinity) or run the statement again.";

    private readonly IDistributedClusterStateProvider _clusterState;
    private readonly TimeSpan _retentionPeriod;
    private readonly ILogger<WebSqlStatementClusterStore> _logger;
    private readonly TimeProvider _time;

    public WebSqlStatementClusterStore(
        IDistributedClusterStateProvider clusterState,
        TimeSpan retentionPeriod,
        ILogger<WebSqlStatementClusterStore> logger,
        TimeProvider? timeProvider = null)
    {
        _clusterState = clusterState ?? throw new ArgumentNullException(nameof(clusterState));
        _retentionPeriod = retentionPeriod > TimeSpan.Zero ? retentionPeriod : TimeSpan.FromMinutes(5);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    public WebSqlStatementClusterStore(
        IDistributedClusterStateProvider clusterState,
        TimeSpan? retentionPeriod = null,
        TimeProvider? timeProvider = null)
        : this(clusterState, retentionPeriod ?? TimeSpan.FromMinutes(5), NullLogger<WebSqlStatementClusterStore>.Instance, timeProvider)
    {
    }

    public DateTimeOffset UtcNow => _time.GetUtcNow();

    private static string RecordKey(string statementId) => $"websql:stmt:{statementId}";
    private static string CancelKey(string statementId) => $"websql:stmt:{statementId}:cancel";

    public async Task SaveAsync(WebSqlStatementClusterRecord record, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        try
        {
            var effective = WithoutResultData(record);
            if (!string.Equals(record.Status.State, "CANCELED", StringComparison.Ordinal))
            {
                var cancelMarker = await _clusterState.GetAsync<string>(CancelKey(record.StatementId), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(cancelMarker))
                {
                    effective = ToCancelledRecord(effective, _time.GetUtcNow());
                }
            }

            await _clusterState.SetAsync(RecordKey(effective.StatementId), effective, _retentionPeriod, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to persist WebSQL statement {StatementId} to cluster state.", LogSanitizer.Sanitize(record.StatementId));
        }
    }

    public async Task<WebSqlStatementClusterRecord?> GetAsync(string statementId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(statementId))
        {
            return null;
        }

        try
        {
            var record = await _clusterState.GetAsync<WebSqlStatementClusterRecord>(RecordKey(statementId), ct).ConfigureAwait(false);
            if (record is null)
            {
                return null;
            }

            if (record.Status.State is "QUEUED" or "RUNNING")
            {
                var cancelMarker = await _clusterState.GetAsync<string>(CancelKey(statementId), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(cancelMarker))
                {
                    return ToCancelledRecord(record, _time.GetUtcNow());
                }
            }

            // Defense in depth: a record written by an older replica may still carry rows; they are never served from shared state.
            return WithoutResultData(record);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load WebSQL statement {StatementId} from cluster state.", LogSanitizer.Sanitize(statementId));
            return null;
        }
    }

    public async Task<bool> MarkCancelledAsync(string statementId, string ownerSid, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(statementId) || string.IsNullOrWhiteSpace(ownerSid))
        {
            return false;
        }

        try
        {
            await _clusterState.SetAsync(CancelKey(statementId), ownerSid, _retentionPeriod, ct).ConfigureAwait(false);

            var existing = await _clusterState.GetAsync<WebSqlStatementClusterRecord>(RecordKey(statementId), ct).ConfigureAwait(false);
            if (existing is not null && existing.Status.State is "QUEUED" or "RUNNING")
            {
                var cancelled = ToCancelledRecord(existing, _time.GetUtcNow());
                await _clusterState.SetAsync(RecordKey(statementId), cancelled, _retentionPeriod, ct).ConfigureAwait(false);
            }

            await _clusterState.PublishEventAsync(CancelChannel, new WebSqlStatementCancelSignal(statementId, ownerSid), ct).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to publish cluster cancellation for WebSQL statement {StatementId}.", LogSanitizer.Sanitize(statementId));
            return false;
        }
    }

    public IAsyncDisposable? SubscribeCancelSignals(Func<WebSqlStatementCancelSignal, ValueTask> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        try
        {
            return _clusterState.SubscribeAsync(CancelChannel, handler);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to subscribe to WebSQL cluster cancellation channel.");
            return null;
        }
    }

    private static WebSqlStatementClusterRecord ToCancelledRecord(WebSqlStatementClusterRecord existing, DateTimeOffset now) =>
        existing with
        {
            Status = new StatementExecutionStatus(
                existing.StatementId,
                "CANCELED",
                null,
                null,
                existing.Status.ElapsedTimeMillis,
                Failure: new SqlFailure(SqlFailureKind.Canceled, SqlFailureClassifier.ClientCanceledMessage),
                CreatedAt: existing.CreatedAtUtc),
            CompletedAtUtc = existing.CompletedAtUtc ?? now
        };

    /// <summary>
    /// The record without result values: no rows, and a failure reduced to its classified fields (the exception text can quote
    /// values). <see cref="WebSqlStatementClusterRecord.RowCount"/> keeps how many rows the owning replica holds.
    /// </summary>
    internal static WebSqlStatementClusterRecord WithoutResultData(WebSqlStatementClusterRecord record)
    {
        var status = record.Status;
        if (status.Data is null && status.Failure?.Exception is null)
        {
            return record;
        }

        return record with
        {
            Status = status with { Data = null, Failure = status.Failure is { } failure ? failure with { Exception = null } : null },
            RowCount = status.Data?.Count ?? record.RowCount
        };
    }
}
