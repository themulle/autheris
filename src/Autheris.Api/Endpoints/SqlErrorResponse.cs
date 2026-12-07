namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using Autheris.Application.Common;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Errors;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

/// <summary>
/// The JSON answer of a governed SQL error (<see cref="SqlCompilerErrorMapper"/>): the status, the stable code and the fixed message of
/// that code (as a governed problem body), the limit kind of a limit error and the trace id. It never carries <c>Exception.Message</c>, driver text,
/// values or row counts. A cost refusal adds <c>estimatedCost</c> and <c>maxAllowedCost</c>: the estimate of the caller's own statement (from its
/// shape, the configured row limits, index metadata and a coarse size class of cross-joined tables; the same numbers MCP <c>analyze_query</c>
/// returns) and the configured limit. Neither is a row count or a value.
/// Shared by WebSQL and the dataset endpoints (Phase 5 M4), so both surfaces answer the same error the same way.
/// </summary>
internal static class SqlErrorResponse
{
    public static async Task WriteAsync(
        HttpContext httpContext, Exception ex, SqlErrorMapping mapped, ILogger logger, string surface, CancellationToken ct)
    {
        SqlCompilerErrorMapper.RecordOutcome(mapped);
        if (mapped.Status >= StatusCodes.Status500InternalServerError && mapped.Status != StatusCodes.Status503ServiceUnavailable &&
            mapped.Status != StatusCodes.Status504GatewayTimeout)
        {
            logger.Error(ex, "{Surface} failed with {Code}. TraceId={TraceId}", surface, mapped.Code, httpContext.TraceIdentifier);
        }
        else
        {
            logger.Warning(ex, "{Surface} rejected with {Code}. TraceId={TraceId}", surface, mapped.Code, httpContext.TraceIdentifier);
        }

        if (mapped.Status == StatusCodes.Status503ServiceUnavailable)
        {
            httpContext.Response.Headers.RetryAfter = "5";
        }

        // `limit` carries the limit kind only, never a count; `line` and `column` are the 1-based syntax error position; the title is the fixed message of the code (never exception text).
        Dictionary<string, object?>? ext = null;
        AddMappedExtensions(ref ext, mapped);
        AddFigureExtensions(ref ext, httpContext, ex, mapped);
        if (ex is Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUpEx)
        {
            ext ??= new Dictionary<string, object?>();
            ext["ticketId"] = stepUpEx.TicketId;
        }
        await ApiProblems.WriteAsync(httpContext, mapped.Status, mapped.Code, mapped.Title, ct, ext).ConfigureAwait(false);
    }

    /// <summary>
    /// Adds the statement estimate and the ceiling of a cost rejection (the caller's own figures, as MCP <c>query_sql</c> returns them),
    /// also when the rejection is wrapped; any other error adds nothing.
    /// </summary>
    internal static void AddCostExtensions(ref Dictionary<string, object?>? ext, Exception ex, in SqlErrorMapping mapped) =>
        AddCostExtensions(ref ext, SqlErrorFigures.From(ex, mapped));

    /// <summary>
    /// Adds the cost figures and, for an exhausted quota or write budget, <c>retryAfterSeconds</c> and the <c>Retry-After</c> header
    /// (<see cref="SqlErrorFigures"/>: typed numbers only, searched in the inner chain, only for the matching code).
    /// </summary>
    internal static void AddFigureExtensions(ref Dictionary<string, object?>? ext, HttpContext httpContext, Exception ex, in SqlErrorMapping mapped)
    {
        var figures = SqlErrorFigures.From(ex, mapped);
        AddCostExtensions(ref ext, figures);
        if (figures.RetryAfterSeconds is { } retryAfter)
        {
            httpContext.Response.Headers.RetryAfter = retryAfter.ToString(System.Globalization.CultureInfo.InvariantCulture);
            ext ??= new Dictionary<string, object?>();
            ext["retryAfterSeconds"] = retryAfter;
        }
    }

    private static void AddCostExtensions(ref Dictionary<string, object?>? ext, in SqlErrorFigures figures)
    {
        if (figures is { EstimatedCost: { } estimated, MaxAllowedCost: { } maxAllowed })
        {
            ext ??= new Dictionary<string, object?>();
            ext["estimatedCost"] = estimated;
            ext["maxAllowedCost"] = maxAllowed;
        }
    }

    /// <summary>Adds the limit kind, the position, the hint and the sanitized subject name of a mapped error to the problem extensions.</summary>
    internal static void AddMappedExtensions(ref Dictionary<string, object?>? ext, in SqlErrorMapping mapped)
    {
        if (mapped.Limit is not null)
        {
            ext ??= new Dictionary<string, object?>();
            ext["limit"] = mapped.Limit;
        }
        if (mapped.Line is not null && mapped.Column is not null)
        {
            ext ??= new Dictionary<string, object?>();
            ext["line"] = mapped.Line.Value;
            ext["column"] = mapped.Column.Value;
        }
        if (mapped.Subject is { } subject)
        {
            ext ??= new Dictionary<string, object?>();
            ext[subject.Kind] = subject.Name;
        }
        if (mapped.Reason is not null)
        {
            ext ??= new Dictionary<string, object?>();
            ext["reason"] = mapped.Reason;
        }
        if (mapped.Hint is not null)
        {
            ext ??= new Dictionary<string, object?>();
            ext["hint"] = mapped.Hint;
        }
    }
}
