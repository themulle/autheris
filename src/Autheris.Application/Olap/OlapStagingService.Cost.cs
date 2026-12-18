namespace Autheris.Application.Olap;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine.Analysis;

/// <summary>The client SQL cost metering and the scope row limit of <see cref="OlapStagingService"/>.</summary>
public sealed partial class OlapStagingService
{
    /// <summary>The engine row limit: the client limit (or <c>DuckDbOlap:MaxResultRows</c>) clamped by the scope's <c>MaxResultRows</c>.</summary>
    internal static int? EffectiveLimit(OlapQueryCommand command, DuckDbOlapOptions options, Autheris.Application.Common.Quota.ScopeExecutionLease lease) =>
        lease.MaxResultRows is > 0
            ? lease.ClampRows(command.Limit is > 0 ? command.Limit.Value : options.MaxResultRows)
            : command.Limit;

    /// <summary>
    /// The cost shape of a statement as DuckDB parsed it: an unbounded scan with its joins, cross joins, set operations and recursion,
    /// so a statement the gateway analyzer cannot read pays for the same constructs as one it can.
    /// </summary>
    internal static SqlQueryMetadata CostShape(OlapSqlInspection inspection) =>
        new(SqlStatementType.Select, [], [], inspection.JoinCount, 0, false, null)
        {
            CrossJoinCount = inspection.CrossJoinCount,
            SetOperationCount = inspection.SetOperationCount,
            HasRecursiveCte = inspection.HasRecursiveCte
        };

    /// <summary>The cost state of one request: the clamped row limit and the reservation taken before staging.</summary>
    private sealed class OlapCost(int? effectiveLimit)
    {
        public int? EffectiveLimit { get; } = effectiveLimit;
        public Autheris.Application.Common.Quota.QueryCostAdmission? Admission { get; set; }
        public bool Ran { get; set; }
        public long StartTimestamp { get; set; } = System.Diagnostics.Stopwatch.GetTimestamp();
    }

    /// <summary>
    /// The client SQL pays the WebSQL statement cost from the caller's bucket before any source is read. Returns the refusal outcome
    /// (the codes and fixed texts of WebSQL), or <c>null</c> when admitted.
    /// </summary>
    /// <remarks>
    /// #1934: <paramref name="keyRequests"/> is the request bound of the key-bound plugin joins of the request; it adds
    /// <c>keyRequests * QueryCost:CostPerSingleRowLookup</c> to the statement price, as on WebSQL.
    /// </remarks>
    private async Task<OlapStagingOutcome?> AdmitCostAsync(
        ClaimsPrincipal user, OlapQueryCommand command, OlapSqlInspection inspection, OlapCost cost, CancellationToken token, long keyRequests = 0)
    {
        try
        {
            // DuckDB-only SQL that the gateway analyzer cannot read is priced by the shape DuckDB's own parser found.
            if (keyRequests > 0 && costQuota is not null)
            {
                int statementCost = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.EstimateAsync(
                    sqlEngine, command.Sql, gatewayOptions.Value, CostShape(inspection), token).ConfigureAwait(false);
                cost.Admission = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.AdmitAsync(
                    costQuota,
                    user,
                    Autheris.Application.Sql.Cost.HttpKeyBindingCost.Apply(statementCost, keyRequests, gatewayOptions.Value.QueryCost),
                    gatewayOptions.Value,
                    token).ConfigureAwait(false);
                cost.StartTimestamp = System.Diagnostics.Stopwatch.GetTimestamp();
                return null;
            }

            cost.Admission = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.EstimateAndAdmitAsync(
                costQuota, sqlEngine, user, command.Sql, gatewayOptions.Value, CostShape(inspection), token).ConfigureAwait(false);
            cost.StartTimestamp = System.Diagnostics.Stopwatch.GetTimestamp();
            return null;
        }
        catch (Exception ex) when (ex is TrinoSqlEngine.Ast.Emit.SqlCostExceededException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException)
        {
            Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped);
            logger.LogWarning("OLAP request refused by the cost gate ({Code}).", mapped.Code);
            int? retryAfter = ex switch
            {
                TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException quota => quota.RetryAfterSeconds,
                TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException => 5,
                _ => null
            };
            return new OlapStagingOutcome(mapped.Status, mapped.Title, ErrorCode: mapped.Code, RetryAfterSeconds: retryAfter);
        }
    }
}
