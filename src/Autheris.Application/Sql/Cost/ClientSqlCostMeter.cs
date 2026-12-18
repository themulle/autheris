namespace Autheris.Application.Sql.Cost;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// Cost metering of client-supplied SQL on the ingresses that do not pass the WebSQL statement gate of the executor
/// (Arrow export with <c>sql</c>, async jobs, OLAP). It uses the WebSQL estimator, <c>WebSql:Cost:MaxStatementCost</c>
/// and the shared cost token bucket, so a statement costs the same on every channel that accepts client SQL.
/// </summary>
public static class ClientSqlCostMeter
{
    /// <summary>
    /// Estimates the cost of <paramref name="sql"/> exactly as the WebSQL statement gate prices it (the WebSQL row limit, not the
    /// larger row cap of the export or job channel; the delivered rows are charged at settlement). A statement the gateway analyzer
    /// cannot parse (a DuckDB-only construct, or no analyzer) is priced by <paramref name="unparsedShape"/> (the shape the executing
    /// engine's own parser found: joins, cross joins, set operations) when the channel has one, otherwise as an unbounded single-table
    /// scan; never as free. Without the shape, a statement made unparsable on purpose would pass the <c>MaxStatementCost</c> gate at
    /// the price of one scan whatever it joins.
    /// </summary>
    public static async Task<int> EstimateAsync(
        ISqlEngine? sqlEngine, string sql, GatewayOptions? options, SqlQueryMetadata? unparsedShape, CancellationToken ct)
    {
        SqlQueryMetadata? metadata = null;
        if (sqlEngine is not null && !string.IsNullOrWhiteSpace(sql))
        {
            try
            {
                metadata = await sqlEngine.AnalyzeAsync(sql.AsMemory(), null, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                metadata = null;
            }
        }

        return SqlStatementCostEstimator.EstimateCost(
            metadata ?? unparsedShape ?? UnparsedStatement,
            SqlRowLimit.For(options?.WebSql ?? new WebSqlOptions()),
            options?.QueryCost ?? new QueryCostOptions(),
            new QueryAnalysisOptions(),
            options?.WebSql?.Cost ?? new WebSqlCostOptions(),
            maxAffectedRows: options?.WebSql?.MaxAffectedRows ?? 1000);
    }

    /// <summary>Estimates <paramref name="sql"/> without an engine shape: SQL the gateway analyzer cannot parse is priced as one unbounded scan.</summary>
    public static Task<int> EstimateAsync(ISqlEngine? sqlEngine, string sql, GatewayOptions? options, CancellationToken ct) =>
        EstimateAsync(sqlEngine, sql, options, unparsedShape: null, ct);

    /// <summary>The price of SQL the analyzer could not read: one unbounded scan without a LIMIT.</summary>
    internal static readonly SqlQueryMetadata UnparsedStatement = new(SqlStatementType.Select, [], [], 0, 0, false, null);

    /// <summary>
    /// Estimates <paramref name="sql"/> and reserves its cost in the caller's bucket (see <see cref="AdmitAsync"/>). Without a quota
    /// service nothing is analyzed and <c>null</c> is returned.
    /// </summary>
    public static Task<QueryCostAdmission?> EstimateAndAdmitAsync(
        IQueryCostQuota? quota, ISqlEngine? sqlEngine, ClaimsPrincipal user, string sql, GatewayOptions? options, CancellationToken ct) =>
        EstimateAndAdmitAsync(quota, sqlEngine, user, sql, options, unparsedShape: null, ct);

    /// <summary>
    /// Like <see cref="EstimateAndAdmitAsync(IQueryCostQuota?, ISqlEngine?, ClaimsPrincipal, string, GatewayOptions?, CancellationToken)"/>;
    /// SQL the gateway analyzer cannot parse is priced by <paramref name="unparsedShape"/> (the executing engine's own parse).
    /// </summary>
    public static Task<QueryCostAdmission?> EstimateAndAdmitAsync(
        IQueryCostQuota? quota,
        ISqlEngine? sqlEngine,
        ClaimsPrincipal user,
        string sql,
        GatewayOptions? options,
        SqlQueryMetadata? unparsedShape,
        CancellationToken ct) =>
        EstimateAndAdmitAsync(quota, sqlEngine, user, sql, options, unparsedShape, keyRequests: 0, ct);

    /// <summary>
    /// Like the overload without <paramref name="keyRequests"/>; #1934: the statement price is raised by the upstream requests of its
    /// key-bound HTTP or plugin joins (<see cref="HttpKeyBindingCost.Apply"/>, the WebSQL request term).
    /// </summary>
    public static async Task<QueryCostAdmission?> EstimateAndAdmitAsync(
        IQueryCostQuota? quota,
        ISqlEngine? sqlEngine,
        ClaimsPrincipal user,
        string sql,
        GatewayOptions? options,
        SqlQueryMetadata? unparsedShape,
        long keyRequests,
        CancellationToken ct)
    {
        if (quota is null)
        {
            return null;
        }

        int estimatedCost = HttpKeyBindingCost.Apply(
            await EstimateAsync(sqlEngine, sql, options, unparsedShape, ct).ConfigureAwait(false), keyRequests, options?.QueryCost);
        return await AdmitAsync(quota, user, estimatedCost, options, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Reserves <paramref name="estimatedCost"/> in the caller's cost bucket. Throws <see cref="SqlCostExceededException"/> over the
    /// transport cap, <see cref="SqlQuotaExhaustedException"/> on an empty bucket and <see cref="SqlQuotaUnavailableException"/> when
    /// the quota backend fails (never an unmetered run). Returns <c>null</c> only when no quota service is registered.
    /// </summary>
    public static async Task<QueryCostAdmission?> AdmitAsync(
        IQueryCostQuota? quota, ClaimsPrincipal user, int estimatedCost, GatewayOptions? options, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (quota is null)
        {
            return null;
        }

        int maxCost = (options?.WebSql?.Cost ?? new WebSqlCostOptions()).MaxStatementCost;
        QueryCostAdmission admission;
        try
        {
            admission = await quota.AdmitAsync(
                new QueryCostRequest(
                    Principal: user,
                    ApiKey: null,
                    ClientIp: null,
                    EstimatedCost: estimatedCost,
                    TransportMaxCost: maxCost,
                    CapByTierMaxCostPerQuery: false),
                ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new SqlQuotaUnavailableException();
        }

        return admission.Outcome switch
        {
            QueryCostOutcome.OverCost => throw new SqlCostExceededException(estimatedCost, admission.MaxAllowedCost),
            QueryCostOutcome.QuotaExhausted => throw new SqlQuotaExhaustedException(admission.RetryAfterSeconds),
            _ => admission
        };
    }

    /// <summary>Settles a reservation with the actual cost of the delivered rows and the elapsed time (failure fee on failure). Idempotent.</summary>
    public static Task SettleAsync(
        IQueryCostQuota? quota,
        QueryCostAdmission? admission,
        long rowsDelivered,
        TimeSpan elapsed,
        bool failed,
        GatewayOptions? options,
        ILogger? logger)
    {
        int actual = SqlStatementCostEstimator.CalculateSettlementCost(
            rowsDelivered,
            elapsed.TotalSeconds,
            options?.QueryCost ?? new QueryCostOptions(),
            options?.WebSql?.Cost ?? new WebSqlCostOptions(),
            failed);
        return SettleCoreAsync(quota, admission, actual, logger);
    }

    /// <summary>Returns the whole reservation: the request was refused by the gateway before any work ran. Idempotent.</summary>
    public static Task RefundAsync(IQueryCostQuota? quota, QueryCostAdmission? admission, ILogger? logger) =>
        SettleCoreAsync(quota, admission, 0, logger);

    private static async Task SettleCoreAsync(IQueryCostQuota? quota, QueryCostAdmission? admission, int actualCost, ILogger? logger)
    {
        if (quota is null || admission is null)
        {
            return;
        }

        try
        {
            await quota.SettleAsync(admission, actualCost, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Failed to settle the client SQL cost reservation.");
        }
    }
}
