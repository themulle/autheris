using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Security;

namespace Autheris.Application.Sql.Federation;

/// <summary>
/// Builds the one refusal a function that is not permitted yields in federated and metric-view statements.
/// The fixed reason "federated" is set only for a non-denylisted name that is permitted on some single source.
/// </summary>
internal static class FederatedFunctionRefusal
{
    public static FunctionNotPermittedException For(SqlQueryMetadata? metadata, string functionName)
    {
        ArgumentNullException.ThrowIfNull(functionName);
        int? line = null;
        int? column = null;
        if (metadata?.FunctionCallSites is { } sites)
        {
            foreach (var site in sites)
            {
                if (string.Equals(site.Name, functionName, StringComparison.Ordinal))
                {
                    line = site.Line;
                    column = site.Column;
                    break;
                }
            }
        }

        var reason = !SqlFunctionPolicy.IsDeniedByDefault(functionName) && SqlDialectMapper.AllSafeDialectFunctions.Contains(functionName)
            ? FunctionNotPermittedException.FederatedReason
            : null;
        return new FunctionNotPermittedException(functionName, line, column, reason);
    }

    /// <summary>Re-throws a builder refusal with the federated reason added; position is kept.</summary>
    public static FunctionNotPermittedException From(FunctionNotPermittedException refusal)
    {
        var enriched = For(null, refusal.FunctionName);
        return enriched.Reason is null
            ? refusal
            : new FunctionNotPermittedException(refusal.FunctionName, refusal.Line, refusal.Column, enriched.Reason);
    }
}
