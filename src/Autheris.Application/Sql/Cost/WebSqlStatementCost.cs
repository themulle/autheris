namespace Autheris.Application.Sql.Cost;

using System;
using System.Collections.Generic;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine.Analysis;

/// <summary>The page window a statement is priced at: rows per page and rows skipped before it.</summary>
public readonly record struct SqlPagePricing(int Size, long Offset);

/// <summary>
/// The one SQL cost path. Execution admission and the cost analysis both price a statement, its ceiling and its row limit here,
/// so the analysis cannot admit a statement that execution denies.
/// </summary>
public static class WebSqlStatementCost
{
    /// <summary>The installation-wide per-statement cost ceiling.</summary>
    public static int InstallationCeiling(WebSqlCostOptions? cost) =>
        cost?.MaxStatementCost > 0 ? cost.MaxStatementCost : WebSqlCostOptions.DefaultMaxStatementCost;

    /// <summary>The ceiling a principal's statement is admitted against: the installation ceiling, bounded by the principal's bucket capacity.</summary>
    public static int EffectiveCeiling(WebSqlCostOptions? cost, ClientQuotaPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return Math.Min(InstallationCeiling(cost), policy.MaxTokensCapacity);
    }

    /// <summary>The row limit of a WebSQL statement: the requested (or configured) limit, capped by the principal's result-row cap.</summary>
    public static SqlRowLimit EffectiveRowLimit(WebSqlOptions? webSql, SqlRowLimit? requested, int? policyMaxResultRows)
    {
        var limit = requested ?? SqlRowLimit.For(webSql ?? new WebSqlOptions());
        return policyMaxResultRows is > 0 and var cap ? limit.CappedAt(cap) : limit;
    }

    /// <summary>
    /// Prices one statement. A page prices the page window (page rows, no unbounded-scan penalty, offset term) for a SELECT;
    /// DML ignores it. Never returns less than the delivered rows imply; a non-finite weight saturates to the maximum (denied).
    /// </summary>
    public static int Estimate(
        SqlQueryMetadata metadata,
        SqlRowLimit rowLimit,
        SqlPagePricing? page,
        IReadOnlyList<WebSqlIndexHint>? indexHints,
        GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(rowLimit);
        ArgumentNullException.ThrowIfNull(options);

        var costOpts = options.QueryCost ?? new QueryCostOptions();
        var webSqlCost = options.WebSql?.Cost ?? new WebSqlCostOptions();

        if (!IsUsableWeight(costOpts.RowCostFactor) || !IsUsableWeight(webSqlCost.AggregateRowCostWeight))
        {
            return int.MaxValue;
        }

        bool priced = page is { Size: > 0 } && metadata.StatementType == SqlStatementType.Select;
        long pageSize = priced ? page!.Value.Size : 0;
        long pageOffset = priced ? Math.Max(0, page!.Value.Offset) : 0;

        int cost = SqlStatementCostEstimator.EstimateCost(
            metadata,
            priced ? new SqlRowLimit(pageSize, pageSize) : rowLimit,
            costOpts,
            new QueryAnalysisOptions(),
            webSqlCost,
            pageOffset: pageOffset,
            isPaged: priced,
            maxAffectedRows: options.WebSql?.MaxAffectedRows ?? 1000);

        if (priced && indexHints is { Count: > 0 } && costOpts.UnindexedRootListSurchargeMultiplier > 1.0)
        {
            double factor = costOpts.RowCostFactor <= 0.0 ? 0.01 : costOpts.RowCostFactor;
            long rTerm = SqlStatementCostEstimator.RowTerm(factor, pageSize, SqlStatementCostEstimator.IsAggregateStatement(metadata), webSqlCost);
            double surcharged = Math.Ceiling(rTerm * costOpts.UnindexedRootListSurchargeMultiplier);
            long extra = double.IsFinite(surcharged) && surcharged < int.MaxValue ? (long)surcharged - rTerm : int.MaxValue;
            cost = (int)Math.Clamp((long)cost + extra, 1, int.MaxValue);
        }

        return cost;
    }

    private static bool IsUsableWeight(double weight) => double.IsFinite(weight) && weight >= 0.0;
}
