namespace Autheris.Application.Sql.Services;

using Autheris.Application.Common;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Application.DataSources;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;

/// <summary>Cluster-state persistence and cross-replica handling for <see cref="WebSqlStatementManager"/>.</summary>
public sealed partial class WebSqlStatementManager
{
    private async Task<StatementExecutionStatus> GetRemoteStatusOrWaitAsync(
        string statementId,
        Sid owner,
        TimeSpan waitTimeout,
        DataSourceTransportFlags ingress,
        CancellationToken ct)
    {
        var record = await _clusterStore!.GetAsync(statementId, ct).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"Statement '{statementId}' was not found or has expired.");

        ValidateOwnerSid(record.OwnerSid, owner);

        if (await RecheckTransportCoreAsync(
                record.StatementId, record.Ingress, record.SourceNames, record.Status.ElapsedTimeMillis, record.CreatedAtUtc, owner, ingress, ct).ConfigureAwait(false) is { } denied)
        {
            return denied;
        }

        if (record.Status.State is "QUEUED" or "RUNNING" && waitTimeout > TimeSpan.Zero)
        {
            var effectiveTimeout = waitTimeout > MaxWaitTimeout ? MaxWaitTimeout : waitTimeout;
            var deadline = _clusterStore.UtcNow + effectiveTimeout;
            while (record.Status.State is "QUEUED" or "RUNNING" && _clusterStore.UtcNow < deadline)
            {
                var remaining = deadline - _clusterStore.UtcNow;
                var delay = remaining < TimeSpan.FromMilliseconds(25) ? remaining : TimeSpan.FromMilliseconds(25);
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, ct).ConfigureAwait(false);
                }

                var refreshed = await _clusterStore.GetAsync(statementId, ct).ConfigureAwait(false);
                if (refreshed is null)
                {
                    break;
                }

                record = refreshed;
            }

            if (record.Status.State == "FINISHED" &&
                await RecheckTransportCoreAsync(
                    record.StatementId, record.Ingress, record.SourceNames, record.Status.ElapsedTimeMillis, record.CreatedAtUtc, owner, ingress, ct).ConfigureAwait(false) is { } deniedAfterWait)
            {
                return deniedAfterWait;
            }
        }

        return RemoteStatus(record);
    }

    /// <summary>
    /// The answer of a replica that does not hold the statement: the shared record carries metadata only, so a finished statement
    /// with rows answers <see cref="WebSqlStatementClusterStore.ResultNodeLocalCode"/> (503-class) instead of an empty or partial
    /// result. A finished statement without rows is complete as it is.
    /// </summary>
    private static StatementExecutionStatus RemoteStatus(WebSqlStatementClusterRecord record)
    {
        var status = record.Status;
        if (!string.Equals(status.State, "FINISHED", StringComparison.Ordinal))
        {
            return status with { Data = null };
        }

        if (record.RowCount == 0)
        {
            return status with { Data = Array.Empty<IReadOnlyList<object?>>() };
        }

        return new StatementExecutionStatus(
            record.StatementId,
            "FAILED",
            null,
            null,
            status.ElapsedTimeMillis,
            Failure: new SqlFailure(
                SqlFailureKind.Unavailable,
                WebSqlStatementClusterStore.ResultNodeLocalMessage,
                WebSqlStatementClusterStore.ResultNodeLocalCode),
            CreatedAt: status.CreatedAt ?? record.CreatedAtUtc);
    }

    private Task PersistStatusAsync(StatementSession session, StatementExecutionStatus status, DateTimeOffset? completedAt) =>
        PersistStatusCoreAsync(session.StatementId, session.UserSid, session.Ingress, session.Sources.Names, session.CreatedAt, status, completedAt);

    private Task PersistStatusCoreAsync(
        string statementId,
        string ownerSid,
        DataSourceTransportFlags ingress,
        IReadOnlyList<string> sourceNames,
        DateTimeOffset createdAt,
        StatementExecutionStatus status,
        DateTimeOffset? completedAt) =>
        _clusterStore!.SaveAsync(
            new WebSqlStatementClusterRecord(
                statementId,
                ownerSid,
                ingress,
                sourceNames,
                status,
                createdAt,
                completedAt),
            CancellationToken.None);

    private ValueTask HandleRemoteCancelSignalAsync(WebSqlStatementCancelSignal signal)
    {
        if (signal is null || !_sessions.TryGetValue(signal.StatementId, out var session))
        {
            return ValueTask.CompletedTask;
        }

        if (!string.Equals(session.UserSid, signal.OwnerSid, StringComparison.Ordinal))
        {
            return ValueTask.CompletedTask;
        }

        session.IsCancelled = true;
        try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
        return ValueTask.CompletedTask;
    }
}
