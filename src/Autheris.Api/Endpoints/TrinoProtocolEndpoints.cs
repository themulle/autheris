namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public static partial class TrinoProtocolEndpoints
{
    private const int MaxBodyBytes = 2 * 1024 * 1024;

    /// <summary>Longest wait for the check of a session change (<c>USE</c>).</summary>
    private static readonly TimeSpan SessionChangeTimeout = TimeSpan.FromSeconds(60);

    [GeneratedRegex(@"\b(INSERT|UPDATE|DELETE|MERGE)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DmlKeywordsRegex();

    public static IEndpointRouteBuilder MapTrinoProtocolEndpoints(this IEndpointRouteBuilder app, GatewayOptions? gatewayOptions = null)
    {
        var trino = app.MapGroup("")
            .WithIngressTransport(DataSourceTransportFlags.Trino)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Full, AuditEventTypes.WebSqlQuery);

        trino.MapPost("/v1/statement", HandleTrinoSubmit)
            .WithName("ExecuteTrinoStatementV1")
            .WithRequestBodyLimit(MaxBodyBytes);

        trino.MapGet("/v1/statement/queued/{statementId}/{token:long:min(0)}", HandleTrinoPoll)
            .WithName("GetTrinoQueuedStatementV1");

        trino.MapGet("/v1/statement/executing/{statementId}/{token:long:min(0)}", HandleTrinoPoll)
            .WithName("GetTrinoExecutingStatementV1");

        trino.MapDelete("/v1/statement/queued/{statementId}/{token:long:min(0)}", HandleTrinoCancel)
            .WithName("CancelTrinoQueuedStatementV1");

        trino.MapDelete("/v1/statement/executing/{statementId}/{token:long:min(0)}", HandleTrinoCancel)
            .WithName("CancelTrinoExecutingStatementV1");

        return app;
    }

    internal static async Task HandleTrinoSubmit(
        HttpContext httpContext,
        IGovernedSqlExecutionService sqlService,
        IOptions<GatewayOptions> gatewayOptions,
        ILoggerFactory loggerFactory)
    {
        var ct = httpContext.RequestAborted;
        var logger = loggerFactory.CreateLogger("Autheris.Api.Trino");

        if (!httpContext.Request.Headers.TryGetValue("X-Trino-User", out var trinoUser) ||
            string.IsNullOrWhiteSpace(trinoUser.ToString()))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.BadRequest,
                "Trino protocol violation: Missing required 'X-Trino-User' header.", ct);
            return;
        }

        var caller = await RequireCallerAsync(httpContext, ct);
        if (caller == null) return;
        var owner = caller.Value;

        var (body, bodyError) = await EndpointSecurity.TryReadBodyAsync(
            httpContext.Request, MaxBodyBytes, "Request body exceeds maximum size limit (2 MB).", ct).ConfigureAwait(false);
        if (bodyError != null)
        {
            await bodyError.ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }

        TrinoResolvedStatement resolved;
        List<KeyValuePair<string, string>>? sessionHeaders = null;
        var session = TrinoSessionHeaders.ReadSession(httpContext);
        if (session.Source is not null && httpContext.Features.Get<Autheris.Domain.Audit.AuditContext>() is { } requestAudit)
        {
            // the entry of the request itself: metadata statements and session changes have no other one
            requestAudit.AdditionalDetails["clientSource"] = session.Source;
        }

        try
        {
            var prepared = TrinoSessionHeaders.ReadPreparedStatements(httpContext);
            resolved = TrinoStatementResolver.Resolve(body!, session, prepared);
            if (resolved.Update is { } update)
            {
                sessionHeaders = TrinoSessionHeaders.Announce(update, prepared);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            await WriteFailureAsync(httpContext, GenerateStatementId(), SqlFailureClassifier.Classify(ex), 0, ex, ct);
            return;
        }

        // a prepared statement is held to the same rule as a statement that runs
        var sql = resolved.Sql ?? resolved.Update?.AddedPrepare?.Sql;
        var statementClass = sql is null ? WebSqlEndpoints.RequestStatementClass.Read : WebSqlEndpoints.ClassifyStatement(sql, logger);
        if (statementClass == WebSqlEndpoints.RequestStatementClass.Write ||
            (statementClass == WebSqlEndpoints.RequestStatementClass.Unparsable && DmlKeywordsRegex().IsMatch(sql!)))
        {
            await DmlRequestGuard.AuditRejectionAsync(httpContext, resolved.DataSource, Autheris.Application.Sql.DmlDenyCodes.TransportNotWired, logger);
            await WriteFailureAsync(httpContext, GenerateStatementId(), new SqlFailure(SqlFailureKind.PolicyDenied, SqlFailureClassifier.GenericAccessDeniedMessage, "ACCESS_DENIED"), 0, null, ct);
            return;
        }

        if (resolved.Sql is null)
        {
            Announce(httpContext, sessionHeaders);
            await TrinoQueryResultsWriter.WriteAsync(httpContext, AnswerWithoutQuery(resolved), 0, null, resolved.Update?.UpdateType, ct);
            return;
        }

        var webSqlOptions = gatewayOptions.Value.WebSql ?? new WebSqlOptions();
        var stepUpContext = httpContext.RequestServices?.GetService<Autheris.Application.Security.IHitLStepUpTicketContext>();
        var governedRequest = new GovernedSqlQueryRequest(
            Sql: resolved.Sql,
            Parameters: resolved.Parameters,
            DataSourceName: resolved.DataSource,
            Transport: SqlTransports.Trino)
        {
            // only the columns of a described statement are returned, so one row is enough
            RowLimit = resolved.Session.DescribeOutput ? new SqlRowLimit(1, 1) : SqlRowLimit.For(webSqlOptions, gatewayOptions.Value.RowLimits?.Trino),
            StepUpTicketId = stepUpContext?.SuppliedTicketId,
            // an approval of the statement is not used up by its description
            StepUpOutputKind = resolved.Session.DescribeOutput ? "describe-output" : null,
            TrinoSession = resolved.Session with { User = resolved.Session.User ?? owner.Value }
        };
        governedRequest.BindStepUpOperation(stepUpContext);

        var waitTimeout = TrinoQueryResultsWriter.ParseWaitTimeout(httpContext.Request);
        var statementManager = httpContext.RequestServices?.GetRequiredService<IWebSqlStatementManager>()
            ?? throw new InvalidOperationException("IWebSqlStatementManager is required.");

        try
        {
            var status = await statementManager.SubmitOrWaitAsync(
                governedRequest,
                httpContext.User,
                owner,
                resolved.Update is null ? waitTimeout : SessionChangeTimeout,
                DataSourceTransportFlags.Trino,
                ct);

            if (resolved.Update is null || status.State is not ("QUEUED" or "RUNNING"))
            {
                if (status.State == "FINISHED")
                {
                    Announce(httpContext, sessionHeaders);
                }

                await TrinoQueryResultsWriter.WriteAsync(httpContext, status, 0, null, resolved.Update?.UpdateType, ct);
                ReportDelivery(statementManager, status, 0);
                return;
            }

            // the session headers belong to the response that ends the statement, so a session change is never continued by polling
            await statementManager.CancelStatementAsync(status.StatementId, httpContext.User, owner, ct);
            await WriteFailureAsync(httpContext, status.StatementId, new SqlFailure(SqlFailureKind.Timeout, SqlFailureClassifier.GenericTimeoutMessage), 0, null, ct);
        }
        catch (Exception ex)
        {
            await WriteFailureAsync(httpContext, GenerateStatementId(), SqlFailureClassifier.Classify(ex), 0, ex, ct);
        }
    }

    private static void ReportDelivery(IWebSqlStatementManager statementManager, StatementExecutionStatus status, long token)
    {
        if (token == TrinoQueryResultsWriter.PageCount(status) - 1)
        {
            statementManager.ResultDelivered(status);
        }
    }

    private static Task WriteFailureAsync(HttpContext httpContext, string statementId, SqlFailure failure, long token, Exception? exception, CancellationToken ct) =>
        TrinoQueryResultsWriter.WriteAsync(httpContext, new StatementExecutionStatus(statementId, "FAILED", null, null, 0, Failure: failure), token, exception, ct);

    private static void Announce(HttpContext httpContext, List<KeyValuePair<string, string>>? headers)
    {
        foreach (var (name, value) in headers ?? [])
        {
            httpContext.Response.Headers[name] = value;
        }
    }

    /// <summary>The result of a statement that reads nothing: a session change, or the parameters of a prepared statement.</summary>
    private static StatementExecutionStatus AnswerWithoutQuery(TrinoResolvedStatement resolved)
    {
        if (resolved.DescribedParameters is not { } count)
        {
            return new StatementExecutionStatus(GenerateStatementId(), "FINISHED", [], [], 0);
        }

        var rows = Enumerable.Range(0, count).Select(static i => (IReadOnlyList<object?>)[(long)i, "unknown"]).ToList();
        return new StatementExecutionStatus(
            GenerateStatementId(), "FINISHED", ["Position", "Type"], rows, 0,
            ColumnTypes: [TrinoColumnTypes.Map(new SqlResultColumn("Position", typeof(long)), []), TrinoColumnType.Varchar]);
    }

    internal static async Task HandleTrinoPoll(
        string statementId,
        long token,
        HttpContext httpContext,
        IWebSqlStatementManager statementManager,
        ILoggerFactory loggerFactory)
    {
        var ct = httpContext.RequestAborted;
        var caller = await RequireCallerAsync(httpContext, ct);
        if (caller == null) return;
        var owner = caller.Value;

        // A whitespace-only id names no statement: answer like an unknown one instead of reaching the manager's guard.
        if (string.IsNullOrWhiteSpace(statementId))
        {
            await StatementNotFoundAsync(httpContext);
            return;
        }

        var waitTimeout = TrinoQueryResultsWriter.ParseWaitTimeout(httpContext.Request);

        try
        {
            var status = await statementManager.GetStatusOrWaitAsync(
                statementId,
                httpContext.User,
                owner,
                waitTimeout,
                DataSourceTransportFlags.Trino,
                ct);

            await TrinoQueryResultsWriter.WriteAsync(httpContext, status, token, ct: ct);
            ReportDelivery(statementManager, status, token);
        }
        catch (System.Collections.Generic.KeyNotFoundException)
        {
            await StatementNotFoundAsync(httpContext);
        }
        catch (SecurityException ex)
        {
            var logger = loggerFactory.CreateLogger("Autheris.Api.Trino");
            logger.LogWarning(ex, "Unauthorized statement access attempt for {StatementId}", statementId);
            await StatementNotFoundAsync(httpContext);
        }
        catch (Exception ex)
        {
            await WriteFailureAsync(httpContext, statementId, SqlFailureClassifier.Classify(ex), token, ex, ct);
        }
    }

    internal static async Task HandleTrinoCancel(
        string statementId,
        long token,
        HttpContext httpContext,
        IWebSqlStatementManager statementManager)
    {
        var ct = httpContext.RequestAborted;
        var caller = await RequireCallerAsync(httpContext, ct);
        if (caller == null) return;
        var owner = caller.Value;

        if (string.IsNullOrWhiteSpace(statementId))
        {
            await StatementNotFoundAsync(httpContext);
            return;
        }

        try
        {
            if (!await statementManager.CancelStatementAsync(statementId, httpContext.User, owner, ct))
            {
                await StatementNotFoundAsync(httpContext);
                return;
            }

            httpContext.Response.StatusCode = StatusCodes.Status204NoContent;
        }
        catch (SecurityException)
        {
            await StatementNotFoundAsync(httpContext);
        }
    }

    private static async Task<Sid?> RequireCallerAsync(HttpContext httpContext, CancellationToken ct)
    {
        var callerIdentity = EndpointSecurity.GetCallerIdentity(httpContext);
        if (string.IsNullOrWhiteSpace(callerIdentity))
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status401Unauthorized, ApiErrorCodes.Unauthorized,
                "A canonical user identity is required.", ct);
            return null;
        }
        return new Sid(callerIdentity);
    }

    private static Task StatementNotFoundAsync(HttpContext httpContext) =>
        ApiProblems.Indistinguishable(StatusCodes.Status404NotFound, ApiErrorCodes.ResourceNotFound, "Statement not found or expired.").ExecuteAsync(httpContext);

    private static string GenerateStatementId() =>
        $"stmt_{RandomNumberGenerator.GetHexString(32, lowercase: true)}";
}
