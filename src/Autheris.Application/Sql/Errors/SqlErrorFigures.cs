namespace Autheris.Application.Sql.Errors;

using System;
using Autheris.Application.Policy.WriteGrants;
using TrinoSqlEngine.Ast.Emit;

/// <summary>
/// The numbers a governed SQL error may add to its answer: the caller's own statement estimate and the configured ceiling of a cost
/// rejection, and the retry delay of an exhausted quota or write budget. Every surface (WebSQL, dataset and named SQL endpoints, Arrow
/// export, async jobs, the global handler, MCP) reads them here, so a cost rejection answers the same way whether the exception was
/// thrown directly or wrapped (the inner chain is searched with the same bound as <see cref="SqlCompilerErrorMapper"/>). A figure is
/// only taken for the code it belongs to, so a different mapped code (a security denial, for example) never carries one.
/// </summary>
public readonly record struct SqlErrorFigures(int? EstimatedCost, int? MaxAllowedCost, int? RetryAfterSeconds)
{
    /// <summary>The figures of <paramref name="exception"/> for its mapped code; all members are null when none applies.</summary>
    public static SqlErrorFigures From(Exception? exception, in SqlErrorMapping mapped)
    {
        switch (mapped.Code)
        {
            case GovernedSqlErrorCodes.QueryCostExceeded:
                var cost = SqlFailureClassifier.FindInChain<SqlCostExceededException>(exception);
                return cost is null ? default : new SqlErrorFigures(cost.EstimatedCost, cost.MaxAllowedCost, null);
            case GovernedSqlErrorCodes.RateLimitExceeded:
                return new SqlErrorFigures(null, null, SqlFailureClassifier.FindInChain<SqlQuotaExhaustedException>(exception)?.RetryAfterSeconds);
            case GovernedSqlErrorCodes.WriteBudgetExhausted:
                return new SqlErrorFigures(null, null, SqlFailureClassifier.FindInChain<WriteBudgetExhaustedException>(exception)?.RetryAfterSeconds);
            default:
                return default;
        }
    }
}
