using System;
using System.Collections.Generic;
using System.Globalization;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

namespace Autheris.Api.Configuration.Validation;

/// <summary>
/// Fails start-up when the SQL cost model contradicts the row limits: a plain SELECT with the largest permitted LIMIT and two joins must stay
/// within <c>WebSql:Cost:MaxStatementCost</c>, and <c>WebSql:Cost:AggregateRowCostWeight</c> must lie in 0.01 to 1.0.
/// Null sections are skipped here (other validators fail closed on them). Failure messages name option paths and numbers only.
/// </summary>
public sealed class WebSqlCostConsistencyOptionsValidator : IValidateOptions<GatewayOptions>
{
    public ValidateOptionsResult Validate(string? name, GatewayOptions opts)
    {
        ArgumentNullException.ThrowIfNull(opts);

        if (opts.QueryCost is null || opts.WebSql?.Cost is null)
        {
            return ValidateOptionsResult.Success;
        }

        var cost = opts.WebSql.Cost;
        var failures = new List<string>();

        double weight = cost.AggregateRowCostWeight;
        if (double.IsNaN(weight) || weight < 0.01 || weight > 1.0)
        {
            failures.Add("Gateway:WebSql:Cost:AggregateRowCostWeight must be between 0.01 and 1.0.");
        }

        long maxRows = LargestEffectiveRows(opts);
        long required = SqlStatementCostEstimator.MinimumConsistentStatementCost(
            opts.QueryCost,
            new QueryAnalysisOptions(),
            maxRows);

        if (required > cost.MaxStatementCost)
        {
            failures.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"Gateway:WebSql:Cost:MaxStatementCost ({cost.MaxStatementCost}) is below the cost {required} of a statement with the largest permitted LIMIT ({maxRows} rows) and two joins; raise Gateway:WebSql:Cost:MaxStatementCost or lower Gateway:WebSql:MaxAllowedRows, Gateway:RowLimits:Trino:MaxAllowedRows, Gateway:RowLimits:Parquet:MaxAllowedRows or Gateway:QueryCost:RowCostFactor."));
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private static long LargestEffectiveRows(GatewayOptions opts)
    {
        var webSql = opts.WebSql;
        long max = SqlRowLimit.For(webSql).Effective(long.MaxValue);
        if (opts.RowLimits is { } limits)
        {
            max = Math.Max(max, SqlRowLimit.For(webSql, limits.Trino).Effective(long.MaxValue));
            max = Math.Max(max, SqlRowLimit.For(webSql, limits.Parquet).Effective(long.MaxValue));
        }

        return max;
    }
}
