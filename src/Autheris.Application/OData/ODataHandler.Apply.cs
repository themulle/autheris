namespace Autheris.Application.OData;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Microsoft.Extensions.Logging;

/// <summary>
/// <c>$apply</c>: <c>groupby</c>/<c>aggregate</c> run only through <see cref="IGovernedAggregationService"/>, so masked and unavailable columns,
/// the minimum group size, the small-group strategy, the privacy policy, the row cap and the cost rules are those of the REST analytics
/// endpoint. No entity row is grouped in memory here.
/// </summary>
public sealed partial class ODataHandler
{
    /// <summary>Response header set when the aggregation suppressed or merged groups below the minimum group size (the payload stays standard OData).</summary>
    public const string GroupsSuppressedHeader = "X-Autheris-Groups-Suppressed";

    /// <summary>The governed aggregation behind <c>$apply</c>. Without it every <c>$apply</c> is answered with 501.</summary>
    internal IGovernedAggregationService? AggregationService { get; init; }

    private async Task<ODataQueryResult> ExecuteApplyAsync(
        ClaimsPrincipal? principal,
        string serviceRootUrl,
        TableIdentifier table,
        int? top,
        int? skip,
        string? select,
        bool includeCount,
        IReadOnlyList<TableOrderBy>? orderBy,
        string? filter,
        ODataQueryExtensions extensions,
        CancellationToken ct)
    {
        // OData evaluates these options on the aggregated set; applying them to the entity rows would answer another question.
        if (filter is not null || select is not null || skip.HasValue || includeCount || extensions.Expand is not null || extensions.SkipToken is not null)
        {
            return Error(400, ODataErrorCodes.InvalidQueryOption,
                "The query option '$apply' cannot be combined with '$filter', '$select', '$skip', '$count', '$expand' or '$skiptoken'; use the 'filter' transformation inside '$apply'.");
        }

        if (AggregationService is not { } aggregation)
        {
            return Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage);
        }

        ODataApplyPlan plan;
        try
        {
            plan = ODataApplyParser.Parse(extensions.Apply!);
        }
        catch (ODataApplyException ex)
        {
            return ex.NotImplemented
                ? Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage)
                : Error(400, ODataErrorCodes.InvalidQueryOption, ex.Message);
        }

        TableFilterClause? where = null;
        if (plan.Filter is not null)
        {
            try
            {
                where = ParseFilter(plan.Filter);
            }
            catch (Exception ex) when (ex is not Autheris.Domain.Exceptions.GatewayInvalidQueryException)
            {
                _logger.LogWarning(ex, "Invalid OData $apply filter expression for {Table}.", table);
                return Error(400, ODataErrorCodes.InvalidQueryOption, "Invalid 'filter' expression in '$apply'.");
            }
        }

        // $top=0 still runs the governed aggregation (one group at most, discarded): the access decision, the column rules and the
        // privacy policy answer it exactly as any other request, so it is never a way to learn about a table without a decision.
        var limit = top.HasValue ? Math.Clamp(top.Value, 0, ResolveMaxTop(RowLimits)) : ResolveDefaultTop(RowLimits);
        var queryLimit = Math.Max(limit, 1);

        if (principal is null)
        {
            return Error(401, "UNAUTHORIZED", ODataErrorCodes.UnauthorizedMessage);
        }

        AggregationResult result;
        try
        {
            var guard = ScopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance;
            result = await guard.RunAsync(principal, apiKey: null, Autheris.Application.Common.Quota.ScopeQueryExecutionGuard.ResolveClientIp(ClientIpResolver), async (lease, scopedCt) =>
            {
                var tableMeta = await _metadataRepo.GetTableMetadataAsync(table, scopedCt).ConfigureAwait(false);
                if (tableMeta != null && !IsExposableObjectKind(tableMeta.Table.ObjectKind))
                {
                    throw new Autheris.Domain.Exceptions.GatewaySecurityException($"Dataset '{table}' is not queryable over OData.", "ACCESS_DENIED");
                }

                var query = new AggregationQuery(
                    Table: table,
                    GroupBy: plan.GroupBy,
                    Aggregates: plan.Aggregates,
                    Where: where,
                    OrderBy: orderBy,
                    Limit: Math.Clamp(lease.ClampRows(queryLimit), 1, queryLimit),
                    Transport: Autheris.Application.Sql.Interfaces.SqlTransports.Rest);
                return await aggregation.ExecuteAggregationAsync(principal, query, scopedCt).ConfigureAwait(false);
            }, ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex) when (!ct.IsCancellationRequested)
        {
            // An aggregate on a non-numeric column, an aggregate without a column, an order the result does not have: the text stays in the log.
            _logger.LogWarning("OData $apply for {Table} rejected: {Message}", table, ex.Message);
            return Error(400, ODataErrorCodes.InvalidQueryOption, ODataErrorCodes.InvalidQueryMessage);
        }
        catch (Exception ex)
        {
            return MapFailure(ex, table, ct);
        }

        var entitySetName = await EntitySetNameForAsync(principal, table, ct).ConfigureAwait(false);
        return new ODataQueryResult(
            Success: true,
            StatusCode: 200,
            Payload: FormatApplyResponse(serviceRootUrl, entitySetName, plan, limit == 0 ? [] : result.Groups),
            Truncated: limit > 0 && result.Truncated)
        {
            GroupsSuppressed = limit > 0 && (result.Suppressed || result.MergedIntoOther)
        };
    }

    /// <summary>
    /// The aggregated set: one object per group with the grouping properties (named as the client wrote them) and the aggregate aliases.
    /// <c>groupby</c> without <c>aggregate</c> answers the distinct groups only.
    /// </summary>
    private static Dictionary<string, object?> FormatApplyResponse(
        string serviceRootUrl, string entitySetName, ODataApplyPlan plan, IReadOnlyList<AggregationGroupRow> groups)
    {
        var properties = plan.GroupBy.Concat(plan.Aggregates.Select(a => a.EffectiveAlias)).ToList();
        var rows = new List<IReadOnlyDictionary<string, object?>>(groups.Count);
        foreach (var group in groups)
        {
            var row = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var property in plan.GroupBy)
            {
                row[property] = TryGetValueIgnoreCase(group.GroupKey, property, out var value) ? value : null;
            }

            foreach (var aggregate in plan.Aggregates)
            {
                var alias = aggregate.EffectiveAlias;
                row[alias] = TryGetValueIgnoreCase(group.Aggregates, alias, out var value) ? value : null;
            }

            rows.Add(row);
        }

        return new Dictionary<string, object?>
        {
            ["@odata.context"] = $"{serviceRootUrl.TrimEnd('/')}/$metadata#{entitySetName}({string.Join(',', properties)})",
            ["value"] = rows
        };
    }
}
