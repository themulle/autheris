namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Budgets;
using Autheris.Application.Sql.Interfaces;
using Microsoft.Extensions.DependencyInjection;

public sealed partial class WebSqlStatementManager
{
    private FinishedResultBudget? _finishedResults;

    /// <summary>
    /// A finished result stays in memory until its session is removed. It counts against a budget of its own, half the size of the budget for
    /// running requests with a quarter of it per user; the sessions of older results that have to give way are removed.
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
            _finishedResults ??= new FinishedResultBudget(capacity, capacity / 4);
            foreach (var old in _finishedResults.Add(statementId, ownerSid, bytes))
            {
                if (_sessions.TryRemove(old, out var removed))
                {
                    ReleaseSession(removed);
                }
            }
        }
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
