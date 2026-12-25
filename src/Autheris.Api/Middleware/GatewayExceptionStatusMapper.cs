namespace Autheris.Api.Middleware;

using System;
using Autheris.Application.Common;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Http;

internal static class GatewayExceptionStatusMapper
{
    internal const int ClientClosedRequest = 499;

    public static int Resolve(Exception ex)
    {
        if (ex == null)
        {
            return StatusCodes.Status500InternalServerError;
        }

        try
        {
            if (SqlCompilerErrorMapper.TryMap(ex, out var mapped))
            {
                return mapped.Status;
            }

            if (ex is GatewayThrottledException or ScopeConcurrencyExceededException)
            {
                return StatusCodes.Status429TooManyRequests;
            }

            return MapStatus(ex);
        }
        catch
        {
            return StatusCodes.Status500InternalServerError;
        }
    }

    internal static int MapStatus(Exception exception) =>
        SqlCompilerErrorMapper.TryMap(exception, out var mapped) ? mapped.Status : MapUnmappedStatus(exception);

    private static int MapUnmappedStatus(Exception exception) => exception switch
    {
        Autheris.Application.Catalog.Services.CatalogReservedSourceNameException => StatusCodes.Status400BadRequest,
        GatewayInvalidQueryException => StatusCodes.Status400BadRequest,
        Autheris.Domain.Model.RowFilterValueException => StatusCodes.Status400BadRequest,
        GatewayThrottledException => StatusCodes.Status429TooManyRequests,
        ScopeConcurrencyExceededException => StatusCodes.Status429TooManyRequests,
        Autheris.Application.Audit.AuditUnavailableException => StatusCodes.Status503ServiceUnavailable,
        Autheris.Application.Governance.Grants.Records.GrantRecordUnavailableException => StatusCodes.Status503ServiceUnavailable,
        GatewayNotImplementedException => StatusCodes.Status501NotImplemented,
        GatewayUnsupportedColumnTypeException => StatusCodes.Status501NotImplemented,
        NotSupportedException => StatusCodes.Status501NotImplemented,
        Antlr4.Runtime.Misc.ParseCanceledException => StatusCodes.Status400BadRequest,
        Antlr4.Runtime.RecognitionException => StatusCodes.Status400BadRequest,
        Exception e when e.InnerException is Antlr4.Runtime.Misc.ParseCanceledException or Antlr4.Runtime.RecognitionException =>
            StatusCodes.Status400BadRequest,
        GatewaySecurityException denial => GatewayDenialStatusMapper.Map(denial).Status,
        _ when GovernanceStoreFailure.IsMarked(exception) => StatusCodes.Status503ServiceUnavailable,
        _ => DataAccessErrorClassifier.Classify(exception) switch
        {
            DataAccessErrorKind.Timeout => StatusCodes.Status504GatewayTimeout,
            DataAccessErrorKind.Unavailable => StatusCodes.Status503ServiceUnavailable,
            DataAccessErrorKind.StatementRejected => StatusCodes.Status400BadRequest,
            _ => StatusCodes.Status500InternalServerError
        }
    };
}
