namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Budgets;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Options.DataSources;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

public sealed partial class WebSqlStatementManager
{
    /// <summary>Error code of a poll for a result that was released before it expired.</summary>
    public const string ResultReleasedCode = "WEBSQL_RESULT_RELEASED";

    /// <summary>Fixed message of <see cref="ResultReleasedCode"/>.</summary>
    public const string ResultReleasedMessage =
        "The result of the statement was released to make room for newer results. Run the statement again and fetch its result without long pauses.";

    internal const string ReleasedMetricName = "autheris_websql_results_released_total";

    private static readonly Counter<long> ReleasedResults = GatewayDiagnostics.Meter.CreateCounter<long>(
        ReleasedMetricName, description: "Finished statement results removed before they expired, by reason (memory, sessions) and by whether a client was still paging");

    private readonly ConcurrentDictionary<string, ReleasedStatement> _released = new(StringComparer.Ordinal);
    private readonly TimeProvider _time = TimeProvider.System;
    private FinishedResultBudget? _finishedResults;

    private sealed record ReleasedStatement(string UserSid, DataSourceTransportFlags Ingress, DateTimeOffset CreatedAt, DateTimeOffset ReleasedAt);

    /// <inheritdoc />
    public void ResultDelivered(StatementExecutionStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        if (status.State == "FINISHED")
        {
            lock (_capacityLock)
            {
                _finishedResults?.Delivered(status.StatementId);
            }
        }
    }

    /// <summary>
    /// A finished result stays in memory until its session is removed. It counts against a budget of its own, half the size of the budget for
    /// running requests. One user may hold three quarters of it: the parallel statements of a service account stay, and there is always room
    /// for the results of others.
    /// </summary>
    private void RetainResult(IServiceProvider services, string statementId, string ownerSid, PreparedStatementResult prepared)
    {
        const long PointerBytes = 8;
        var bytes = prepared.Data.Sum(static row => row.Sum(static cell =>
            PointerBytes + GlobalInFlightByteBudget.InFlightByteReservation.EstimateBytes(cell)));
        lock (_capacityLock)
        {
            if (_disposed)
            {
                return;
            }

            var capacity = (services.GetService<GlobalInFlightByteBudget>()?.MaxBytes
                ?? GlobalInFlightByteBudget.DefaultMaxBytes) / 2;
            _finishedResults ??= new FinishedResultBudget(capacity, capacity / 4 * 3);
            foreach (var (old, paging) in _finishedResults.Add(statementId, ownerSid, bytes, _time.GetUtcNow()))
            {
                ReleaseEarly(old, "memory", paging);
            }
        }
    }

    /// <summary>
    /// Removes as many completed statements as a new one needs room for, in the order of <see cref="FinishedResultBudget.ReleaseOrder"/>. Called
    /// under the capacity lock.
    /// </summary>
    private void ReleaseSessionsEarly(IEnumerable<StatementSession> completed, int count)
    {
        var now = _time.GetUtcNow();
        List<string> oldestFirst = [.. completed.OrderBy(static s => s.CreatedAt).Select(static s => s.StatementId)];
        foreach (var id in (_finishedResults?.ReleaseOrder(oldestFirst, now) ?? oldestFirst).Take(count))
        {
            ReleaseEarly(id, "sessions", _finishedResults?.IsPaging(id, now) == true);
        }
    }

    /// <summary>
    /// Removes a statement before it expires. A client that asks for its result later gets <see cref="ResultReleasedCode"/> instead of the answer
    /// for an unknown statement. Called under the capacity lock.
    /// </summary>
    private void ReleaseEarly(string statementId, string reason, bool paging)
    {
        if (!_sessions.TryGetValue(statementId, out var session))
        {
            return;
        }

        if (session.ExecutionTask.IsCompletedSuccessfully)
        {
            if (_released.Count >= _maxTotalSessions)
            {
                _released.TryRemove(_released.MinBy(static r => r.Value.ReleasedAt).Key, out _);
            }

            _released[statementId] = new ReleasedStatement(session.UserSid, session.Ingress, session.CreatedAt, _time.GetUtcNow());
            ReleasedResults.Add(1, new KeyValuePair<string, object?>("reason", reason), new KeyValuePair<string, object?>("paging", paging));
            _logger?.LogWarning("The result of statement {StatementId} was released before it expired ({Reason}); a client was still paging: {Paging}", statementId, reason, paging);
        }

        _sessions.TryRemove(statementId, out _);
        ReleaseSession(session);
    }

    /// <summary>The answer for a statement whose result was released early, or null for one that is unknown here.</summary>
    private StatementExecutionStatus? ReleasedStatus(string statementId, Sid owner, DataSourceTransportFlags ingress)
    {
        if (!_released.TryGetValue(statementId, out var released))
        {
            return null;
        }

        ValidateOwnerSid(released.UserSid, owner);
        return released.Ingress != ingress
            ? null
            : new StatementExecutionStatus(
                statementId, "FAILED", null, null, 0, Failure: new SqlFailure(SqlFailureKind.Unavailable, ResultReleasedMessage, ResultReleasedCode), CreatedAt: released.CreatedAt);
    }

    /// <summary>
    /// Whether the answer of a metadata statement may still be served after the governance data changed: the statement is answered again for the
    /// caller, and every stored row must still be part of the answer. Rows that became visible meanwhile do not matter.
    /// </summary>
    private Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>> MetadataRepeat(GovernedSqlQueryRequest request, GovernedSqlResult answer)
    {
        var stored = RowDigests(answer);
        return async (services, user, ct) =>
        {
            try
            {
                return await TryExecuteMetadataAsync(services, request, user, ct).ConfigureAwait(false) is { } now && stored.IsSubsetOf(RowDigests(now));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return false;
            }
        };
    }

    private static HashSet<string> RowDigests(GovernedSqlResult result) =>
        result.Rows.Select(row => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(result.Columns.Select(c => row.GetValueOrDefault(c)))))).ToHashSet();
}
