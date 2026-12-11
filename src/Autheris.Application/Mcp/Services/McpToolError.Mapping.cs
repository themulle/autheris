namespace Autheris.Application.Mcp.Services;

using Autheris.Application.Sql.Errors;
using Autheris.Domain.Exceptions;
using TrinoSqlEngine.Ast.Emit;

public static partial class McpToolError
{
    /// <summary>
    /// Maps a failure of a dataset query (filter, select, orderBy, access) to the code the HTTP dataset endpoint answers for the same input.
    /// A denied, hidden or unknown dataset is one answer: an unspecific security refusal and a table denial answer like an unknown
    /// dataset, while a specific governed refusal (a limit, a refused function, ...) keeps its code, as on the HTTP endpoint.
    /// False for cancellation, timeouts, transport and concurrency failures (they have their own results) and for anything unmapped
    /// (the tool boundary answers those).
    /// </summary>
    public static bool TryMapQueryDatasetFailure(Exception ex, out string envelope)
    {
        envelope = string.Empty;

        // A source that is not usable (also one disabled between the rewrite and the transport gate) hides its datasets: unknown dataset.
        if (Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(ex))
        {
            envelope = DatasetNotFoundEnvelope();
            return true;
        }

        if (ex is TimeoutException or TransportNotAllowedException or ScopeConcurrencyExceededException)
        {
            return false;
        }

        if (ex is TableNotFoundException or GatewayForbiddenException or GatewayUnauthorizedException or UnauthorizedAccessException)
        {
            envelope = DatasetNotFoundEnvelope();
            return true;
        }

        if (ex is HttpRequiredArgumentMissingException)
        {
            envelope = Serialize(McpErrorCodes.HttpRequiredArgumentMissing, string.Empty);
            return true;
        }

        if (SqlCompilerErrorMapper.TryMap(ex, out var mapped))
        {
            SqlCompilerErrorMapper.RecordOutcome(mapped);
            envelope = mapped.Code switch
            {
                GovernedSqlErrorCodes.SyntaxError => Serialize(McpErrorCodes.InvalidQuery, McpErrorCodes.FixedMessage(McpErrorCodes.InvalidQuery)),
                GovernedSqlErrorCodes.PolicyDenied or GovernedSqlErrorCodes.PolicyViolation => DatasetNotFoundEnvelope(),
                _ => Serialize(FromSql(ex, mapped))
            };
            return true;
        }

        // Fail closed: a security refusal the mapper does not know is a denial.
        if (ex is System.Security.SecurityException)
        {
            envelope = DatasetNotFoundEnvelope();
            return true;
        }

        // After the mapping: the parser reports a syntax error as an OperationCanceledException subtype, a real cancellation maps to nothing.
        if (ex is OperationCanceledException)
        {
            return false;
        }

        if (ex is ArgumentException)
        {
            envelope = Serialize(McpErrorCodes.InvalidQuery, McpErrorCodes.FixedMessage(McpErrorCodes.InvalidQuery));
            return true;
        }

        return false;
    }

    private static string DatasetNotFoundEnvelope() =>
        Serialize(McpErrorCodes.DatasetNotFound, McpErrorCodes.FixedMessage(McpErrorCodes.DatasetNotFound));

    /// <summary>Maps a failure of a semantic metric query: unknown, denied and unresolvable metrics are one answer.</summary>
    public static string MapMetricQueryFailure(Exception ex)
    {
        switch (ex)
        {
            case KeyNotFoundException or TableNotFoundException or GatewayForbiddenException:
                return Serialize(McpErrorCodes.MetricNotFound, string.Empty);
            case GatewayInvalidQueryException invalid:
                // An unknown metric must not differ from a denied one.
                return Serialize(invalid.ErrorCode == Autheris.Application.Analytics.AggregationErrorCodes.UnknownMetric
                    ? McpErrorCodes.MetricNotFound
                    : McpErrorCodes.IsCatalogueCode(invalid.ErrorCode) ? invalid.ErrorCode : McpErrorCodes.InvalidMetricQuery, string.Empty);
            case ArgumentException:
                return Serialize(McpErrorCodes.InvalidMetricQuery, string.Empty);
            case GatewaySecurityException security:
                return Serialize(McpErrorCodes.IsCatalogueCode(security.ErrorCode) ? security.ErrorCode : McpErrorCodes.Forbidden, string.Empty);
            default:
                return Serialize(McpErrorCodes.ExecutionFailed, string.Empty);
        }
    }
}
