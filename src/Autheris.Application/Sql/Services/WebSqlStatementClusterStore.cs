namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Text.Json;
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

public sealed record WebSqlStatementClusterRecord(
    string StatementId,
    string OwnerSid,
    DataSourceTransportFlags Ingress,
    IReadOnlyList<string> SourceNames,
    StatementExecutionStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? CompletedAtUtc = null);

/// <summary>
/// Persists WebSQL statement execution state and cross-replica cancel signals in <see cref="IDistributedClusterStateProvider"/>.
/// </summary>
public sealed class WebSqlStatementClusterStore
{
    internal const string CancelChannel = "websql:stmt:cancel";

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
            var effective = record;
            if (!string.Equals(record.Status.State, "CANCELED", StringComparison.Ordinal))
            {
                var cancelMarker = await _clusterState.GetAsync<string>(CancelKey(record.StatementId), ct).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(cancelMarker))
                {
                    effective = ToCancelledRecord(record, _time.GetUtcNow());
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

            return record with { Status = NormalizeStatus(record.Status) };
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

    private static StatementExecutionStatus NormalizeStatus(StatementExecutionStatus status)
    {
        if (status.Data is null || status.Data.Count == 0)
        {
            return status;
        }

        var normalizedRows = new List<IReadOnlyList<object?>>(status.Data.Count);
        foreach (var row in status.Data)
        {
            var values = new object?[row.Count];
            for (var i = 0; i < row.Count; i++)
            {
                values[i] = row[i] is JsonElement element ? UnwrapJsonElement(element) : row[i];
            }

            normalizedRows.Add(values);
        }

        return status with { Data = normalizedRows };
    }

    private static object? UnwrapJsonElement(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        JsonValueKind.String => element.GetString(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Number when element.TryGetInt32(out var intVal) => intVal,
        JsonValueKind.Number when element.TryGetInt64(out var longVal) => longVal,
        JsonValueKind.Number when element.TryGetDouble(out var doubleVal) => doubleVal,
        _ => element
    };
}
