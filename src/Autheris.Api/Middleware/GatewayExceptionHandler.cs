using System.Diagnostics;
using System.Globalization;
using Autheris.Api.Errors;
using Autheris.Application.Common;
using Autheris.Application.Sql.Errors;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;

namespace Autheris.Api.Middleware;

/// <summary>
/// O9 (OData hardening): last line of defence for exceptions no endpoint handled.
/// Registered with <c>UseExceptionHandler()</c> inside the pipeline, so the developer exception page that ASP.NET Core
/// adds in Development never sees an exception. Answers with application/problem+json: status, generic title and a
/// trace id; never exception text, stack trace, source paths or database error messages.
/// </summary>
public sealed class GatewayExceptionHandler(ILogger<GatewayExceptionHandler> logger) : IExceptionHandler
{
    /// <summary>Non-standard status used by nginx and others for "client closed request".</summary>
    internal const int ClientClosedRequest = 499;

    private const int UnavailableRetryAfterSeconds = 5;

    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(exception);

        if (httpContext.Response.HasStarted)
        {
            logger.LogError(exception, "Unhandled exception after the response started for {Path}.", Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(httpContext.Request.Path));
            return false;
        }

        var traceId = Activity.Current?.TraceId.ToHexString() ?? httpContext.TraceIdentifier;

        if (Activity.Current != null && Activity.Current.IsAllDataRequested)
        {
            var errType = Autheris.Domain.Diagnostics.TelemetryExceptionPolicy.ErrorType(exception);
            Activity.Current.SetStatus(ActivityStatusCode.Error, errType);
            Activity.Current.SetTag(Autheris.Domain.Diagnostics.TelemetryAttributes.ErrorType, errType);
        }

        if (httpContext.RequestAborted.IsCancellationRequested)
        {
            logger.LogInformation("Request {Path} cancelled by the client ({ExceptionType}). TraceId={TraceId}", Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(httpContext.Request.Path), exception.GetType().Name, traceId);
            httpContext.Response.StatusCode = ClientClosedRequest;
            return true;
        }

        var isControlPlane = IsControlPlanePath(httpContext.Request.Path);

        // WP-X0a: compiler, policy and DML errors carry a stable `code` and the fixed message of that code.
        string? code = null;
        string? limit = null;
        string? hint = null;
        string? ticketId = exception is HitLStepUpRequiredException stepUp ? stepUp.TicketId : null;
        SqlErrorFigures figures = default;
        (int status, string title, int? retryAfter) = (0, string.Empty, null);
        if (SqlCompilerErrorMapper.TryMap(exception, out var mapped) && (!isControlPlane || !IsDataSourceOnlySqlMapping(mapped.Code)))
        {
            SqlCompilerErrorMapper.RecordOutcome(mapped);
            figures = SqlErrorFigures.From(exception, mapped);
            (status, title, retryAfter) = (mapped.Status, mapped.Title,
                figures.RetryAfterSeconds ?? (mapped.Status == StatusCodes.Status503ServiceUnavailable ? UnavailableRetryAfterSeconds : null));
            code = mapped.Code;
            limit = mapped.Limit;
            hint = mapped.Hint;
        }
        else if (exception is Autheris.Application.Catalog.Services.CatalogReservedSourceNameException)
        {
            status = StatusCodes.Status400BadRequest;
            title = "The dataset references a reserved system or catalog name.";
            code = ApiErrorCodes.CatalogReservedSourceName;
        }
        else if (exception is GatewayThrottledException throttled)
        {
            status = StatusCodes.Status429TooManyRequests;
            title = "Too many concurrent requests. Retry later.";
            retryAfter = throttled.RetryAfterSeconds;
            code = "TOO_MANY_REQUESTS";
        }
        else if (exception is ScopeConcurrencyExceededException scopeThrottled)
        {
            status = StatusCodes.Status429TooManyRequests;
            title = "Too many concurrent queries are active for this client scope. Retry later.";
            retryAfter = scopeThrottled.RetryAfterSeconds;
            code = ApiErrorCodes.ScopeConcurrencyExceeded;
        }
        else if (exception is GatewayInvalidQueryException invalidQuery)
        {
            (status, title, retryAfter) = Map(exception, isControlPlane);
            code = ApiErrorCodes.Resolve(status, invalidQuery.ErrorCode);
        }
        else
        {
            (status, title, retryAfter) = Map(exception, isControlPlane);
            code = (exception as GatewaySecurityException) is { } denied
                ? GatewayDenialStatusMapper.SpecificCode(denied) ?? CodeForStatus(status)
                : CodeForStatus(status);

            if (exception is Autheris.Application.Governance.Grants.Records.GrantRecordUnavailableException)
            {
                code = ApiErrorCodes.GrantRecordUnavailable;
            }
            else if (status == StatusCodes.Status503ServiceUnavailable && GovernanceStoreFailure.IsMarked(exception))
            {
                code = ApiErrorCodes.GovernanceStoreUnavailable;
            }
        }

        if (status >= StatusCodes.Status500InternalServerError)
        {
            logger.LogError(exception, "Unhandled exception for {Path} mapped to {Status}. TraceId={TraceId}", Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(httpContext.Request.Path), status, traceId);
        }
        else
        {
            logger.LogWarning("Request {Path} rejected with {Status} ({ExceptionType}). TraceId={TraceId}", Autheris.Domain.Diagnostics.LogSanitizer.Sanitize(httpContext.Request.Path), status, exception.GetType().Name, traceId);
        }

        httpContext.Response.Clear();
        await GatewayProblemWriter.WriteAsync(
            httpContext, status, title, code, retryAfter, limit, traceId, cancellationToken, hint, ticketId, figures.EstimatedCost, figures.MaxAllowedCost).ConfigureAwait(false);
        return true;
    }

    private static (int Status, string Title, int? RetryAfter) Denial(GatewaySecurityException denial)
    {
        var (status, title) = GatewayDenialStatusMapper.Map(denial);
        return (status, title, null);
    }

    /// <summary>every problem carries a stable code derived from its status only, never from exception data.</summary>
    private static string CodeForStatus(int status) => status switch
    {
        StatusCodes.Status400BadRequest => ApiErrorCodes.BadRequest,
        StatusCodes.Status401Unauthorized => ApiErrorCodes.Unauthorized,
        StatusCodes.Status403Forbidden => ApiErrorCodes.AccessDenied,
        StatusCodes.Status408RequestTimeout => ApiErrorCodes.RequestTimeout,
        StatusCodes.Status413PayloadTooLarge => ApiErrorCodes.PayloadTooLarge,
        StatusCodes.Status414UriTooLong => ApiErrorCodes.UriTooLong,
        StatusCodes.Status431RequestHeaderFieldsTooLarge => ApiErrorCodes.RequestHeaderFieldsTooLarge,
        StatusCodes.Status429TooManyRequests => ApiErrorCodes.TooManyRequests,
        StatusCodes.Status501NotImplemented => ApiErrorCodes.NotImplemented,
        StatusCodes.Status503ServiceUnavailable => ApiErrorCodes.ServiceUnavailable,
        StatusCodes.Status504GatewayTimeout => ApiErrorCodes.GatewayTimeout,
        _ => ApiErrorCodes.InternalError
    };

    private static readonly PathString[] ControlPlanePrefixes =
    [
        new(ApiRoutes.Consents),
        new(ApiRoutes.MeUsage),
        new(ApiRoutes.Me2fa),
        new(ApiRoutes.Governance),
        new("/api/v1/authz"),
        new("/api/v1/grants"),
        new("/api/v1/catalog"),
        new("/api/v1/identity"),
        new(ApiRoutes.Admin),
        new("/api/v1/scim"),
        new("/api/v1/audit"),
        new("/api/v1/usage"),
        new(ApiRoutes.Webhooks),
        new("/api/v1/domains"),
        new("/api/v1/products"),
        new("/api/v1/access-profiles")
    ];

    private static bool IsControlPlanePath(PathString path)
    {
        if (!path.HasValue)
        {
            return false;
        }

        // The bulk route sits under the consents root but is classified as data-plane, as before the root was renamed.
        if (path.StartsWithSegments(ApiRoutes.ConsentsBulk, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var prefix in ControlPlanePrefixes)
        {
            if (path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDataSourceOnlySqlMapping(string code) =>
        code is SourceDriftErrors.SchemaMismatchCode
            or SourceDriftErrors.PermissionDeniedCode
            or TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.StatementRejected;

    private static (int Status, string Title, int? RetryAfter) Map(Exception exception, bool isControlPlane) => exception switch
    {
        // the framework message names the binding parameter; only the status survives, with a fixed text.
        BadHttpRequestException { StatusCode: StatusCodes.Status413PayloadTooLarge } => (StatusCodes.Status413PayloadTooLarge, "The request is too large.", null),
        BadHttpRequestException { StatusCode: StatusCodes.Status408RequestTimeout } => (StatusCodes.Status408RequestTimeout, "The request timed out.", null),
        BadHttpRequestException { StatusCode: StatusCodes.Status414UriTooLong } => (StatusCodes.Status414UriTooLong, "The request URI is too long.", null),
        BadHttpRequestException { StatusCode: StatusCodes.Status431RequestHeaderFieldsTooLarge } => (StatusCodes.Status431RequestHeaderFieldsTooLarge, "The request headers are too large.", null),
        BadHttpRequestException => (StatusCodes.Status400BadRequest, "The request is malformed.", null),
        Autheris.Application.Catalog.Services.CatalogReservedSourceNameException => (StatusCodes.Status400BadRequest, "The dataset references a reserved system or catalog name.", null),
        GatewayInvalidQueryException => (StatusCodes.Status400BadRequest, "The query is invalid.", null),
        Autheris.Domain.Model.RowFilterValueException => (StatusCodes.Status400BadRequest, "A row filter value does not fit the type of its column.", null),
        GatewayThrottledException e => (StatusCodes.Status429TooManyRequests, "Too many concurrent requests. Retry later.", e.RetryAfterSeconds),
        ScopeConcurrencyExceededException e => (StatusCodes.Status429TooManyRequests, "Too many concurrent queries are active for this client scope. Retry later.", e.RetryAfterSeconds),
        Autheris.Application.Audit.AuditUnavailableException => (StatusCodes.Status503ServiceUnavailable, "The audit store is temporarily unavailable. Retry later.", UnavailableRetryAfterSeconds),
        Autheris.Application.Governance.Grants.Records.GrantRecordUnavailableException => (StatusCodes.Status503ServiceUnavailable, "The grant record store is temporarily unavailable. Retry later.", UnavailableRetryAfterSeconds),
        // migrations still pending: fail closed with a retryable 503 instead of a 500 plus error log.
        Autheris.Infrastructure.Persistence.Migrations.GovernanceStoreNotReadyException => (StatusCodes.Status503ServiceUnavailable, "The governance store is not ready yet. Retry later.", UnavailableRetryAfterSeconds),
        Autheris.Domain.Exceptions.CatalogSnapshotNotReadyException => (StatusCodes.Status503ServiceUnavailable, "The catalog is not loaded yet. Retry later.", UnavailableRetryAfterSeconds),
        Autheris.Domain.Exceptions.CatalogSearchIndexNotReadyException => (StatusCodes.Status503ServiceUnavailable, "The catalog search index is not ready yet. Retry later.", UnavailableRetryAfterSeconds),
        GatewayNotImplementedException => (StatusCodes.Status501NotImplemented, "The requested feature or data source capability is not implemented.", null),
        GatewayUnsupportedColumnTypeException => (StatusCodes.Status501NotImplemented, "The requested column type is not supported.", null),
        NotSupportedException => (StatusCodes.Status501NotImplemented, "The requested operation is not supported.", null),
        Antlr4.Runtime.Misc.ParseCanceledException => (StatusCodes.Status400BadRequest, "Invalid SQL syntax.", null),
        Antlr4.Runtime.RecognitionException => (StatusCodes.Status400BadRequest, "Invalid SQL syntax.", null),
        Exception e when e.InnerException is Antlr4.Runtime.Misc.ParseCanceledException or Antlr4.Runtime.RecognitionException =>
            (StatusCodes.Status400BadRequest, "Invalid SQL syntax.", null),
        GatewaySecurityException denial => Denial(denial),
        // the governance database could not be reached (shared by all replicas): fail closed per request, readiness is unchanged
        _ when GovernanceStoreFailure.IsMarked(exception) => (StatusCodes.Status503ServiceUnavailable, "The governance store is temporarily unavailable. Retry later.", UnavailableRetryAfterSeconds),
        _ => DataAccessErrorClassifier.Classify(exception) switch
        {
            DataAccessErrorKind.Timeout => (StatusCodes.Status504GatewayTimeout, "The request exceeded the execution time limit.", null),
            DataAccessErrorKind.Unavailable => (StatusCodes.Status503ServiceUnavailable, "The data source is temporarily unavailable. Retry later.", UnavailableRetryAfterSeconds),
            DataAccessErrorKind.StatementRejected when !isControlPlane => (StatusCodes.Status400BadRequest, "The data source rejected the SQL statement.", null),
            _ => (StatusCodes.Status500InternalServerError, "The request could not be processed.", (int?)null)
        }
    };
}
