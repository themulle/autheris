namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Http;

public static class TrinoQueryResultsWriter
{
    public const int PageRows = 4096;

    private const double MaxDurationMilliseconds = 24 * 3_600_000d;

    /// <summary>Parses a wait time. A malformed or non-finite value gives one second; a finite value is clamped to 0..24 hours.</summary>
    internal static TimeSpan ParseDuration(string text)
    {
        text = text.Trim();
        if (text.EndsWith("ms", StringComparison.OrdinalIgnoreCase) && TryNumber(text[..^2], out var ms))
        {
            return FromMilliseconds(ms);
        }
        if (text.EndsWith("s", StringComparison.OrdinalIgnoreCase) && TryNumber(text[..^1], out var s))
        {
            return FromMilliseconds(s * 1000d);
        }
        if (text.EndsWith("m", StringComparison.OrdinalIgnoreCase) && TryNumber(text[..^1], out var m))
        {
            return FromMilliseconds(m * 60_000d);
        }
        if (TryNumber(text, out var rawNum))
        {
            return FromMilliseconds(rawNum > 100 ? rawNum : rawNum * 1000d);
        }

        return TimeSpan.FromSeconds(1);
    }

    private static bool TryNumber(string text, out double value) =>
        double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out value);

    private static TimeSpan FromMilliseconds(double milliseconds) =>
        double.IsFinite(milliseconds)
            ? TimeSpan.FromMilliseconds(Math.Clamp(milliseconds, 0d, MaxDurationMilliseconds))
            : TimeSpan.FromSeconds(1);

    internal static TimeSpan ParseWaitTimeout(HttpRequest request, TimeSpan? defaultWait = null)
    {
        var def = defaultWait ?? TimeSpan.FromSeconds(1);
        string? val = request.Query.TryGetValue("maxWait", out var maxWaitVal) && !string.IsNullOrWhiteSpace(maxWaitVal)
            ? maxWaitVal.ToString().Trim()
            : request.Headers.TryGetValue("X-Trino-Wait-Timeout", out var headerVal) && !string.IsNullOrWhiteSpace(headerVal)
                ? headerVal.ToString().Trim()
                : null;

        if (string.IsNullOrWhiteSpace(val)) return def;
        var duration = ParseDuration(val);
        return duration < TimeSpan.Zero ? TimeSpan.Zero : duration > TimeSpan.FromSeconds(300) ? TimeSpan.FromSeconds(300) : duration;
    }

    /// <summary>The pages of a finished result; an empty result has one.</summary>
    internal static int PageCount(StatementExecutionStatus status) => Math.Max(1, ((status.Data?.Count ?? 0) + PageRows - 1) / PageRows);

    public static Task WriteAsync(
        HttpContext httpContext,
        StatementExecutionStatus status,
        long token,
        CancellationToken ct = default) =>
        WriteAsync(httpContext, status, token, null, null, ct);

    public static Task WriteAsync(
        HttpContext httpContext,
        StatementExecutionStatus status,
        long token,
        Exception? exception,
        CancellationToken ct = default) =>
        WriteAsync(httpContext, status, token, exception, null, ct);

    /// <param name="updateType">The name of a statement that changes the session; clients read the session headers only when it is set.</param>
    public static async Task WriteAsync(
        HttpContext httpContext,
        StatementExecutionStatus status,
        long token,
        Exception? exception,
        string? updateType,
        CancellationToken ct = default)
    {
        string reportedState;
        string? nextUri = null;
        IReadOnlyList<IReadOnlyList<object?>>? pageData = null;
        bool isLastPage = false;

        var baseUri = $"{httpContext.Request.Scheme}://{httpContext.Request.Host.Value}{httpContext.Request.PathBase.Value}";
        var infoUri = $"{baseUri}/v1/statement/info/{status.StatementId}";

        if (status.State is "FAILED" or "CANCELED")
        {
            reportedState = "FAILED";
        }
        else if (status.State is "QUEUED" or "RUNNING")
        {
            if (token != 0)
            {
                httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            reportedState = status.State;
            nextUri = $"{baseUri}/v1/statement/executing/{status.StatementId}/{token}";
        }
        else // FINISHED
        {
            int totalRows = status.Data?.Count ?? 0;
            int totalPages = PageCount(status);

            if (token < 0 || token >= totalPages)
            {
                httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            isLastPage = token >= totalPages - 1;
            reportedState = isLastPage ? "FINISHED" : "RUNNING";

            if (!isLastPage)
            {
                nextUri = $"{baseUri}/v1/statement/executing/{status.StatementId}/{token + 1}";
            }

            int startIndex = (int)(token * PageRows);
            int count = Math.Min(PageRows, Math.Max(0, totalRows - startIndex));
            pageData = status.Data != null ? status.Data.Skip(startIndex).Take(count).ToList() : [];
        }

        httpContext.Response.StatusCode = StatusCodes.Status200OK;
        httpContext.Response.ContentType = "application/json; charset=utf-8";

        var trinoStats = new
        {
            state = reportedState,
            queued = reportedState == "QUEUED",
            scheduled = true,
            nodes = 1,
            totalSplits = 1,
            queuedSplits = 0,
            runningSplits = reportedState == "RUNNING" ? 1 : 0,
            completedSplits = reportedState == "FINISHED" ? 1 : 0,
            cpuTimeMillis = status.ElapsedTimeMillis,
            wallTimeMillis = status.ElapsedTimeMillis,
            queuedTimeMillis = 0L,
            elapsedTimeMillis = status.ElapsedTimeMillis,
            processedRows = (long)(status.Data?.Count ?? 0),
            processedBytes = 0L,
            physicalInputBytes = 0L,
            peakMemoryBytes = 0L,
            spilledBytes = 0L
        };

        var responseObj = new Dictionary<string, object?>
        {
            ["id"] = status.StatementId,
            ["infoUri"] = infoUri,
            ["stats"] = trinoStats
        };

        if (nextUri != null)
        {
            responseObj["nextUri"] = nextUri;
        }

        if (pageData != null)
        {
            var trinoColumns = status.Columns?.Select((name, i) =>
            {
                var type = status.ColumnTypes != null && i < status.ColumnTypes.Count ? status.ColumnTypes[i] : TrinoColumnType.Varchar;
                return new
                {
                    name,
                    type = type.Name,
                    typeSignature = new
                    {
                        rawType = type.RawType,
                        arguments = type.Arguments.Select(value => new { kind = "LONG", value }).ToList()
                    }
                };
            }).ToList();

            if (trinoColumns != null)
            {
                responseObj["columns"] = trinoColumns;
            }
            if (status.Columns is not { Count: 0 })
            {
                // clients refuse data without columns, even an empty list
                responseObj["data"] = pageData;
            }
        }

        if (updateType is not null && reportedState != "FAILED")
        {
            responseObj["updateType"] = updateType;
        }

        if (reportedState == "FAILED")
        {
            var trinoError = Error(status, exception);
            responseObj["error"] = trinoError;
        }

        Autheris.Application.Products.StaleReads.Report(status.StaleAsOf);
        if (isLastPage && Warnings(status) is { Length: > 0 } warnings)
        {
            responseObj["warnings"] = warnings;
        }

        await httpContext.Response.WriteAsJsonAsync(responseObj, /* Status200OK */ ct);
    }

    private static object[] Warnings(StatementExecutionStatus status)
    {
        static object Warning(int code, string name, string message) => new { warningCode = new { code, name }, message };

        List<object> warnings = [];
        if (status.Truncated)
        {
            warnings.Add(Warning(0x0F00_0001, "AUTHERIS_ROW_LIMIT", "The result was truncated at the gateway row limit."));
        }

        if (status.StaleAsOf is { } staleAsOf)
        {
            warnings.Add(Warning(
                0x0F00_0002, "AUTHERIS_STALE_DATA", $"A data product could not be refreshed; its rows are from {Autheris.Application.Products.StaleReads.Format(staleAsOf)}."));
        }

        return [.. warnings];
    }

    private static Dictionary<string, object?> Error(StatementExecutionStatus status, Exception? exception)
    {
        var failure = status.Failure;
        var kind = failure?.Kind ?? (status.State == "CANCELED" ? SqlFailureKind.Canceled : SqlFailureKind.Internal);
        var (errorType, errorCode, categoryName) = Category(kind);

        string message = failure?.FixedMessage ?? (kind == SqlFailureKind.Canceled ? SqlFailureClassifier.GenericCanceledMessage : SqlFailureClassifier.GenericServerErrorMessage);
        var errorName = GovernedErrorName(failure, kind, categoryName);
        var ticketId = string.Equals(errorName, HitLStepUpRequiredException.Code, StringComparison.Ordinal) ? failure?.TicketId : null;
        var trinoError = new Dictionary<string, object?>
        {
            ["message"] = ClientMessage(message, failure, ticketId),
            ["errorCode"] = StandardCode(errorName) ?? errorCode,
            ["errorName"] = errorName,
            ["errorType"] = errorType
        };
        if (ticketId is not null)
        {
            trinoError["ticketId"] = Autheris.Application.Security.GatewayMintedValues.Mark(ticketId);
        }

        if (ResolveErrorLocation(status, failure, exception) is { } location)
        {
            trinoError["errorLocation"] = new { lineNumber = location.LineNumber, columnNumber = location.ColumnNumber };
        }

        return trinoError;
    }

    /// <summary>The error number of Trino for a name of <see cref="Autheris.Application.Sql.TrinoStatementException"/>.</summary>
    private static int? StandardCode(string errorName) => errorName switch
    {
        "NOT_FOUND" => 5,
        "SCHEMA_NOT_FOUND" => 45,
        "TABLE_NOT_FOUND" => 46,
        "MISSING_CATALOG_NAME" => 56,
        "MISSING_SCHEMA_NAME" => 57,
        "TYPE_MISMATCH" => 58,
        "INVALID_LITERAL" => 59,
        "AMBIGUOUS_NAME" => 62,
        "INVALID_ARGUMENTS" => 76,
        "TOO_MANY_ARGUMENTS" => 77,
        "INVALID_PARAMETER_USAGE" => 80,
        "STACK_OVERFLOW" => 108,
        _ => null
    };

    /// <summary>The Trino error type, code and standard name of a failure kind.</summary>
    internal static (string Type, int Code, string Name) Category(SqlFailureKind kind) => kind switch
    {
        SqlFailureKind.InvalidQuery => ("USER_ERROR", 1, "SYNTAX_ERROR"),
        SqlFailureKind.PolicyDenied => ("USER_ERROR", 4, "PERMISSION_DENIED"),
        SqlFailureKind.TransportDenied => ("USER_ERROR", 4, TransportNotAllowedException.Code),
        SqlFailureKind.NotSupported => ("USER_ERROR", 13, "NOT_SUPPORTED"),
        SqlFailureKind.Canceled => ("USER_ERROR", 3, "USER_CANCELED"),
        SqlFailureKind.Timeout => ("INSUFFICIENT_RESOURCES", 131075, "EXCEEDED_TIME_LIMIT"),
        SqlFailureKind.Throttled => ("INSUFFICIENT_RESOURCES", 131074, "QUERY_QUEUE_FULL"),
        SqlFailureKind.Unavailable => ("EXTERNAL", 16777216, "SERVICE_UNAVAILABLE"),
        _ => ("INTERNAL_ERROR", 65536, "GENERIC_INTERNAL_ERROR")
    };

    /// <summary>
    /// The <c>errorName</c> of a failed statement: the stable governed code of the failure (for example <c>REQUIRED_FILTER_COLUMN_MISSING</c>,
    /// <c>QUERY_COST_QUOTA_EXCEEDED</c>, <c>STEP_UP_REQUIRED</c>), so a Trino client sees the same code as <c>POST /api/v1/sql</c>. Generic
    /// fallback codes (generic access denial, syntax error, timeout, throttling) keep the Trino standard name of their category, and an internal or canceled failure never names a provider code.
    /// <c>errorType</c> and <c>errorCode</c> stay the Trino category of the kind.
    /// </summary>
    internal static string GovernedErrorName(SqlFailure? failure, SqlFailureKind kind) => GovernedErrorName(failure, kind, Category(kind).Name);

    private static string GovernedErrorName(SqlFailure? failure, SqlFailureKind kind, string categoryName)
    {
        var code = failure?.Code;
        if (kind is SqlFailureKind.Internal or SqlFailureKind.Canceled || code is null || IsGenericCode(code) || !IsStableCode(code))
        {
            return categoryName;
        }

        return code;
    }

    /// <summary>The fixed message, followed by the server hint of the code and, for a step-up challenge, the ticket and the retry header.</summary>
    private static string ClientMessage(string fixedMessage, SqlFailure? failure, string? ticketId)
    {
        if (ticketId is not null)
        {
            return $"{fixedMessage} Ticket: {ticketId}. After approval, retry with the {Autheris.Application.Security.HitLStepUpTicketContext.TicketHeaderName} header.";
        }

        return failure?.Hint is { Length: > 0 } hint ? $"{fixedMessage} Hint: {hint}" : fixedMessage;
    }

    private static bool IsGenericCode(string code) => code is
        "ACCESS_DENIED" or "BAD_REQUEST" or "TOO_MANY_REQUESTS" or "NOT_IMPLEMENTED" or "INTERNAL_ERROR" or
        TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyDenied or
        TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.PolicyViolation or
        TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.SyntaxError or
        TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.Timeout;

    private static bool IsStableCode(string code)
    {
        if (code.Length is < 2 or > 64 || code[0] is < 'A' or > 'Z')
        {
            return false;
        }

        foreach (var c in code)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_'))
            {
                return false;
            }
        }

        return true;
    }

    internal static (int LineNumber, int ColumnNumber)? ResolveErrorLocation(
        StatementExecutionStatus? status,
        SqlFailure? failure,
        Exception? exception = null)
    {
        if (failure?.Line is not null && failure?.Column is not null && failure.Line.Value > 0 && failure.Column.Value > 0)
        {
            return (failure.Line.Value, failure.Column.Value);
        }

        if (status?.ErrorLine is not null && status?.ErrorColumn is not null && status.ErrorLine.Value > 0 && status.ErrorColumn.Value > 0)
        {
            return (status.ErrorLine.Value, status.ErrorColumn.Value);
        }

        if (exception is not null)
        {
            var loc = SqlFailureClassifier.ExtractErrorLocation(exception);
            if (loc is not null) return loc;
        }

        if (failure?.Exception is not null)
        {
            var loc = SqlFailureClassifier.ExtractErrorLocation(failure.Exception);
            if (loc is not null) return loc;
        }

        return null;
    }
}
