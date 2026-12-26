namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Diagnostics;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Internal;
using Autheris.Application.Sql.ListParameters;
using Autheris.Application.Sql.Paging;
using Autheris.Application.Sql.Synthetic;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;


public sealed partial class GovernedSqlExecutor
{
    /// <summary>
    /// True when the statement binds a client list or a caller attribute value (BC-129-16): a driver message can quote such a value, so
    /// the exception text is not logged for it.
    /// </summary>
    internal static bool BindsValueFromTheCaller(CompiledSql compiled, IReadOnlyDictionary<string, object?> clientValues) =>
        clientValues.Values.Any(v => v is ClientListValue) ||
        compiled.Parameters.Any(p => p.Origin == ParameterOrigin.Policy && p.SourceName != null && Autheris.Application.Identity.Attributes.CallerAttributeParameterName.IsReserved(p.SourceName));

    /// <summary>Every value bound to the statement (client scalars, client list elements, compiled policy values), for log redaction.</summary>
    internal static IEnumerable<object?> BoundValuesOf(CompiledSql compiled, IReadOnlyDictionary<string, object?> clientValues)
    {
        foreach (var value in clientValues.Values)
        {
            if (value is ClientListValue list)
            {
                for (int i = 0; i < list.Count; i++)
                {
                    yield return list[i];
                }
            }
            else
            {
                yield return value;
            }
        }

        foreach (var parameter in compiled.Parameters)
        {
            yield return parameter.Value;
        }
    }

    /// <summary>
    /// A driver error becomes a typed error with a stable code and fixed message. Timeouts, unavailability and drift
    /// are classified first (504, 503, 502). Non-driver errors pass through unchanged. The log carries the driver message, the inner
    /// exception and the provider error list with every bound value redacted; the exception object only when no caller value is bound.
    /// </summary>
    private GovernedSqlException? SanitizeProviderError(Exception error, TargetSqlDialect dialect, string dataSourceName, GovernedRewrite rewrite, IReadOnlyDictionary<string, object?> clientValues)
    {
        var compiled = rewrite.Compiled;
        bool clientListsBound = BindsValueFromTheCaller(compiled, clientValues);
        if (error is GovernedSqlException || !IsProviderError(error))
        {
            return null;
        }

        var classified = DataAccessErrorClassifier.Classify(error);
        if (classified is DataAccessErrorKind.Timeout or DataAccessErrorKind.Unavailable) return null;

        var mapped = DmlErrorSanitizer.Map(dialect, error);
        if (mapped.Code == GovernedSqlErrorCodes.ProviderError && classified == DataAccessErrorKind.StatementRejected)
            mapped = new GovernedSqlException(GovernedSqlErrorCodes.StatementRejected, dialect);

        if (mapped.Code == GovernedSqlErrorCodes.TypeMismatch)
        {
            // The caller is told that his statement does not fit; a stored row policy can be the cause as well, so the log names the tables.
            _logger?.LogWarning("WebSQL statement on data source {DataSource} compares a value with a column of another type; the statement or a row policy of these tables is the cause: {Tables}", dataSourceName, string.Join(", ", rewrite.AccessedTables));
        }

        // a recursion limit (SQL Server 530, Oracle ORA-32044) is logged by type and number only, never with the driver message.
        var diagnostics = DataAccessErrorClassifier.Describe(error);
        var traceId = Activity.Current?.TraceId.ToString();
        bool recursionLimit = mapped.Code == GovernedSqlErrorCodes.LimitExceeded;
        // the driver texts with every bound value, quoted literal and echoed data value removed (none for a recursion limit)
        var details = recursionLimit ? default : ProviderErrorDetails.Describe(error, BoundValuesOf(compiled, clientValues));
        // the Windows authentication category and managed NTLM step/status of a failed login (non-secret, set only for a source auth failure)
        var auth = SqlSourceAuthLogFields.From(error);
        if (clientListsBound || recursionLimit)
        {
            // driver messages can carry bound values; the exception is not logged when caller values or client lists are bound.
            _logger?.LogWarning("WebSQL provider error on data source {DataSource} ({Dialect}); the caller receives a sanitized error. ErrorType={ErrorType} ErrorNumber={ErrorNumber} ErrorSeverityClass={ErrorSeverityClass} ErrorState={ErrorState} ErrorClass={ErrorClass} ProviderMessage={ProviderMessage} InnerError={InnerError} ProviderErrors={ProviderErrors} ClientConnectionId={ClientConnectionId} WindowsAuthFailureCategory={WindowsAuthFailureCategory} NtlmStep={NtlmStep} NtlmStatus={NtlmStatus} NtlmExceptionType={NtlmExceptionType} NtlmExceptionMessage={NtlmExceptionMessage} TraceId={TraceId}",
                dataSourceName, dialect, diagnostics.ErrorType, diagnostics.ErrorNumber, diagnostics.ErrorSeverityClass, diagnostics.SqlState, diagnostics.ErrorClass, details.Message, details.InnerError, details.Errors, details.ClientConnectionId, auth.WindowsAuthFailureCategory, auth.NtlmStep, auth.NtlmStatus, auth.NtlmExceptionType, auth.NtlmExceptionMessage, traceId);
        }
        else
        {
            _logger?.LogWarning(error, "WebSQL provider error on data source {DataSource} ({Dialect}); the caller receives a sanitized error. ErrorType={ErrorType} ErrorNumber={ErrorNumber} ErrorSeverityClass={ErrorSeverityClass} ErrorState={ErrorState} ErrorClass={ErrorClass} ProviderMessage={ProviderMessage} InnerError={InnerError} ProviderErrors={ProviderErrors} ClientConnectionId={ClientConnectionId} WindowsAuthFailureCategory={WindowsAuthFailureCategory} NtlmStep={NtlmStep} NtlmStatus={NtlmStatus} NtlmExceptionType={NtlmExceptionType} NtlmExceptionMessage={NtlmExceptionMessage} TraceId={TraceId}",
                dataSourceName, dialect, diagnostics.ErrorType, diagnostics.ErrorNumber, diagnostics.ErrorSeverityClass, diagnostics.SqlState, diagnostics.ErrorClass, details.Message, details.InnerError, details.Errors, details.ClientConnectionId, auth.WindowsAuthFailureCategory, auth.NtlmStep, auth.NtlmStatus, auth.NtlmExceptionType, auth.NtlmExceptionMessage, traceId);
        }

        return mapped;
    }

    /// <summary>
    /// A provider's unknown-column error is a denial by default. When every table of the statement is fully visible to the caller (the probe is
    /// present) the column is named from the client statement text; nothing of the driver message is used. Without a name the denial stays.
    /// </summary>
    private static GovernedSqlException? NameUnknownColumn(GovernedSqlException? sanitized, UnknownColumnProbe? probe, TargetSqlDialect dialect)
    {
        if (sanitized?.Code != GovernedSqlErrorCodes.PolicyDenied || probe is null ||
            !UnknownColumnResolver.TryFind(probe, out var name, out var line, out var column))
        {
            return sanitized;
        }

        return new SqlUnknownColumnException(name, line, column, dialect);
    }

    // An OverflowException is the driver failing to hold a result value in its CLR type (PostgreSQL exp(numeric) beyond decimal): a data error, not a gateway fault.
    internal static bool IsProviderError(Exception error)
    {
        for (var current = error; current is not null; current = current.InnerException)
        {
            if (current is DbException or OverflowException or IProviderStatementFailure)
            {
                return true;
            }
        }

        return false;
    }

    private static string ErrorCodeOf(Exception error) =>
        SqlCompilerErrorMapper.TryMap(error, out var mapping) ? mapping.Code : "UNMAPPED";

    /// <summary>The audit reason of a rejected statement: the gateway's own policy message, or the stable code of an engine rejection.</summary>
    private static string DeniedReason(Exception error) => error switch
    {
        WebSqlPolicyException { Code: GovernedSqlErrorCodes.CompilerInvariant } => GovernedSqlErrorCodes.CompilerInvariant,
        WebSqlPolicyException => error.Message,
        SecurityException => ErrorCodeOf(error),
        _ => SqlCompilerErrorMapper.TryMap(error, out var mapping) ? mapping.Code : BadRequestCode
    };

    /// <summary>The audit code of an <see cref="ArgumentException"/> that no mapper rule owns (an empty or oversized statement).</summary>
    private const string BadRequestCode = "SQL_BAD_REQUEST";

    /// <summary>
    /// L-4: what the compile half refuses and audits before it rethrows: every security exception, and every exception that the error
    /// mapper owns or that is a bad request (<see cref="ArgumentException"/>). A client that cancelled is not a rejection.
    /// </summary>
    private static bool IsAuditedRejection(Exception error, CancellationToken ct) =>
        error is SecurityException ||
        (!(error is OperationCanceledException && ct.IsCancellationRequested) &&
         (error is ArgumentException || SqlCompilerErrorMapper.TryMap(error, out _)));

    /// <summary>
    /// The data source a page token binds to. It is derived from the request (the named source, else the configured default), never from
    /// the rewrite's resolved source, so the request that continues a page verifies against the same value the issuing request bound.
    /// </summary>
    private string PageTokenSourceBinding(GovernedSqlQueryRequest request) =>
        string.IsNullOrWhiteSpace(request.DataSourceName)
            ? _options.Value.WebSql.DefaultDataSourceName
            : _dataSourceResolver.ResolveAllowedDataSource(request.DataSourceName);

    private void NotifyPageOutcome(GovernedSqlQueryRequest request, ClaimsPrincipal user, GovernedRewrite? rewrite, bool isTruncated, KeysetCaptureReader? keysetCapture = null)
    {
        if (request.Page == null || request.OnPageOutcome == null)
        {
            return;
        }

        var pageResponse = new GovernedSqlPageResponse(request.Page.Number, request.Page.Offset, request.Page.Size);
        string? nextToken = null;
        string? pagingUnavailable = rewrite?.PagingUnavailable;
        if (pagingUnavailable == null && isTruncated)
        {
            long nextOffset = checked(request.Page.Offset + request.Page.Size);
            long maxOffset = _options.Value.WebSql.Paging?.MaxOffset ?? 10_000;
            if (TryEncodeKeysetNextToken(request, user, keysetCapture, nextOffset, maxOffset) is { } keysetToken)
            {
                nextToken = keysetToken;
            }
            else if (nextOffset > maxOffset)
            {
                pagingUnavailable = "offset_limit";
            }
            else if (user.GetUserSid() == null)
            {
                pagingUnavailable = "caller_not_bindable";
            }
            else
            {
                nextToken = EncodePageToken(request, user, nextOffset);
            }
        }
        Func<int, string?>? resumeAfter = null;
        if (rewrite?.PagingUnavailable == null)
        {
            long maxResumeOffset = _options.Value.WebSql.Paging?.MaxOffset ?? 10_000;
            resumeAfter = rowsKept =>
            {
                if (rowsKept < 1
                    || rowsKept >= request.Page.Size
                    || user.GetUserSid() == null)
                {
                    return null;
                }

                try
                {
                    // Past the offset window, or on a keyset page, only a keyset token can resume; it is minted from the key values of the
                    // last row that was kept, never from the last row read.
                    return request.Keyset is not null || request.Page.Offset + rowsKept > maxResumeOffset
                        ? TryEncodeKeysetResumeToken(request, user, keysetCapture, rowsKept)
                        : EncodePageToken(request, user, request.Page.Offset + rowsKept);
                }
                catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or OverflowException)
                {
                    return null;
                }
            };
        }

        request.OnPageOutcome(new GovernedSqlPageOutcome(pageResponse, nextToken, pagingUnavailable, resumeAfter));
    }

    /// <summary>Signs a continuation token for <paramref name="offset"/> with the binding every page token of this request carries.</summary>
    private string EncodePageToken(GovernedSqlQueryRequest request, ClaimsPrincipal user, long offset) =>
        _pageTokenCodec.EncodeToken(
            request.Sql,
            request.TokenBoundParameters,
            user,
            PageTokenSourceBinding(request),
            request.Transport ?? "WebSql",
            offset,
            request.Page!.Size,
            checked((int)((offset / request.Page.Size) + 1)),
            TimeSpan.FromMinutes(_options.Value.WebSql.Paging?.TokenLifetimeMinutes ?? 15));

}
