namespace Autheris.Application.OData;

using System;
using System.Threading;
using Autheris.Application.Analytics;
using Autheris.Application.Common;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging;

public sealed partial class ODataHandler
{
    /// <summary>
    /// Maps a failure of an entity set read, an aggregation or an expansion to the OData answer. Messages are fixed (no table, column,
    /// native type or exception text) except in Development where a denial may carry its reason. The order of the checks is the order
    /// the former catch chain had, so every existing answer stays the same.
    /// </summary>
    private ODataQueryResult MapFailure(Exception exception, TableIdentifier table, CancellationToken ct)
    {
        switch (exception)
        {
            case Autheris.Domain.Exceptions.ScopeConcurrencyExceededException scEx:
                _logger.LogWarning("OData query for {Table} throttled by scope concurrency limit.", table);
                return Error(429, "SCOPE_CONCURRENCY_EXCEEDED", "Too many concurrent queries are active for this client scope. Retry later.", scEx.RetryAfterSeconds);
            case var ex when ct.IsCancellationRequested:
                // O8: the client went away; SqlClient reports the cancelled command as SqlException, not as cancellation.
                _logger.LogInformation("OData query for {Table} cancelled by the client ({ExceptionType}).", table, ex.GetType().Name);
                return Error(499, ODataErrorCodes.ClientClosedRequest, ODataErrorCodes.FixedMessage(ODataErrorCodes.ClientClosedRequest)!);
        }

        if (MapAggregationFailure(exception, table) is { } aggregationResult)
        {
            return aggregationResult;
        }

        switch (exception)
        {
            case Autheris.Domain.Exceptions.HttpPageLimitExceededException pages:
                _logger.LogWarning("OData query for {Table} rejected: {Message}", table, pages.Message);
                return Error(400, pages.ErrorCode, pages.Message);
            case Autheris.Domain.Exceptions.GatewayInvalidQueryException iqEx:
                // The executor text names properties, columns and tables (an existence oracle); it stays in the log.
                _logger.LogWarning("OData query for {Table} rejected: {Message}", table, iqEx.Message);
                return Error(400, ODataErrorCodes.InvalidQueryOption, ODataErrorCodes.InvalidQueryMessage);
            case Autheris.Domain.Exceptions.GatewayThrottledException thEx:
                _logger.LogWarning("OData query for {Table} throttled (too many concurrent reads).", table);
                return Error(429, ODataErrorCodes.TooManyRequests, ODataErrorCodes.TooManyRequestsMessage, thEx.RetryAfterSeconds);
            case Autheris.Domain.Exceptions.GatewayNotImplementedException niEx:
                _logger.LogWarning("OData query for {Table} uses an unsupported option: {Message}", table, niEx.Message);
                return Error(501, ODataErrorCodes.NotImplemented, ODataErrorCodes.NotImplementedMessage);
            case Autheris.Domain.Exceptions.GatewayUnsupportedColumnTypeException utEx:
                // The exception names the column and its native type (backend fingerprint); both stay in the log.
                _logger.LogWarning(utEx, "OData query for {Table} hit an unsupported column type.", table);
                return Error(501, ODataErrorCodes.UnsupportedColumnType, ODataErrorCodes.UnsupportedColumnTypeMessage);
            case Autheris.Domain.Exceptions.GatewaySecurityException { ErrorCode: "RESPONSE_TOO_LARGE" }:
                // O11: a size limit is not an access decision; tell the client how to narrow the request.
                _logger.LogWarning("OData query for {Table} exceeded the response size limit.", table);
                return Error(400, ODataErrorCodes.ResponseTooLarge, ODataErrorCodes.FixedMessage(ODataErrorCodes.ResponseTooLarge)!);
            case Autheris.Domain.Exceptions.TableNotFoundException nfEx:
                _logger.LogWarning("OData query for {Table} not found: {Message}", table, nfEx.Message);
                // Same answer as for a hidden table in every environment (also Development): no existence oracle, no exception text.
                return Error(403, ODataErrorCodes.AccessDenied, GenericDenied);
            case Autheris.Domain.Exceptions.GatewayUnauthorizedException unEx:
                _logger.LogWarning("OData query for {Table} unauthorized: {Message}", table, unEx.Message);
                return Error(401, "UNAUTHORIZED", ODataErrorCodes.UnauthorizedMessage);
            case Autheris.Domain.Exceptions.TransportNotAllowedException { SourceNotUsable: true }:
                // A source that is unknown or not enabled: its entity sets are hidden, so the answer is the one for an unknown entity set (every
                // environment). A transport refusal of an enabled source is only reached after an allowed access decision and keeps its code.
                _logger.LogWarning("OData query for {Table} names a source that is not usable.", table);
                return Error(403, ODataErrorCodes.AccessDenied, GenericDenied);
            case Autheris.Domain.Exceptions.TransportNotAllowedException:
            {
                // Issue #447: stable code and fixed text, also in verbose mode (no source name, no sub-reason).
                _logger.LogWarning("OData query for {Table} refused: the data source does not allow this transport.", table);
                const string transportDenied = "Access to the data source is not allowed over this transport.";
                return Error(403, Autheris.Domain.Exceptions.TransportNotAllowedException.Code, transportDenied);
            }
            case Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUp:
                _logger.LogInformation("OData query for {Table} requires HitL step-up approval (TicketId={TicketId}).", table, stepUp.TicketId);
                return new ODataQueryResult(
                    Success: false,
                    StatusCode: 403,
                    Payload: ODataResponseFormatter.FormatErrorResponse(
                        Autheris.Domain.Exceptions.HitLStepUpRequiredException.Code,
                        Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage,
                        stepUp.TicketId),
                    ErrorCode: Autheris.Domain.Exceptions.HitLStepUpRequiredException.Code,
                    ErrorMessage: Autheris.Domain.Exceptions.HitLStepUpRequiredException.FixedMessage);
            case Autheris.Domain.Exceptions.GatewaySecurityException secEx:
                _logger.LogWarning("OData query for {Table} forbidden: {Message}", table, secEx.Message);
                return Error(403, "ACCESS_DENIED", _verboseErrors ? secEx.Message : GenericDenied);
            case var ex when Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(ex) is null && DataAccessErrorClassifier.Classify(ex) == DataAccessErrorKind.Timeout:
                _logger.LogWarning(ex, "OData query for {Table} timed out.", table);
                return Error(504, ODataErrorCodes.ExecutionTimeout, ODataErrorCodes.FixedMessage(ODataErrorCodes.ExecutionTimeout)!, TimeoutRetryAfterSeconds);
            case var ex when Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(ex) is null && DataAccessErrorClassifier.Classify(ex) == DataAccessErrorKind.Unavailable:
                // O7: deadlock, failover, exhausted pool: retryable, and the database error text stays in the log.
                _logger.LogWarning(ex, "OData query for {Table} failed with a transient data source error.", table);
                return Error(503, ODataErrorCodes.ServiceUnavailable, ODataErrorCodes.FixedMessage(ODataErrorCodes.ServiceUnavailable)!, UnavailableRetryAfterSeconds);
            case var ex when Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(ex):
                // A source that is not enabled: its entity sets are hidden, so the answer is the missing one.
                _logger.LogWarning("OData query for {Table} names a source that is not usable.", table);
                return Error(403, ODataErrorCodes.AccessDenied, GenericDenied);
            case var ex when Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped):
                _logger.LogWarning("OData query for {Table} rejected by SQL compiler or policy: {Code}", table, mapped.Code);
                Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.RecordOutcome(mapped);
                return Error(mapped.Status, mapped.Code, mapped.Title, mapped.Status == 503 ? UnavailableRetryAfterSeconds : null);
            default:
                _logger.LogError(exception, "OData query for {Table} failed unexpectedly.", table);
                return Error(500, "INTERNAL_ERROR", _verboseErrors ? exception.Message : "The data access request could not be processed. Contact support.");
        }
    }

    /// <summary>
    /// The refusals of the governed aggregation behind <c>$apply</c>: the codes and fixed texts of the REST analytics endpoint, so a
    /// masked column, an unavailable column, the privacy policy or the row cap answer alike on both channels. Null for other failures.
    /// </summary>
    private ODataQueryResult? MapAggregationFailure(Exception exception, TableIdentifier table)
    {
        (int Status, string Code, string Message)? answer = exception switch
        {
            MaskedAggregationException => (403, MaskedAggregationException.ErrorCodeConst, "Aggregation or grouping on a masked column is not permitted."),
            AggregationColumnUnavailableException => (403, AggregationColumnUnavailableException.ErrorCodeConst, AggregationColumnUnavailableException.FixedMessage),
            AggregationFilterRejectedException => (400, AggregationFilterRejectedException.ErrorCodeConst, AggregationFilterRejectedException.FixedMessage),
            AggregationRowCapExceededException => (400, AggregationRowCapExceededException.ErrorCodeConst, AggregationRowCapExceededException.FixedMessage),
            AggregationPrivacyRestrictedException => (400, AggregationPrivacyRestrictedException.ErrorCodeConst, AggregationPrivacyRestrictedException.FixedMessage),
            AggregationTimeBucketUnsupportedException => (400, AggregationTimeBucketUnsupportedException.ErrorCodeConst, AggregationTimeBucketUnsupportedException.FixedMessage),
            _ => null
        };

        if (answer is not { } a)
        {
            return null;
        }

        _logger.LogWarning("OData $apply for {Table} refused by the aggregation policy: {Code}", table, a.Code);
        return Error(a.Status, a.Code, a.Message);
    }
}
