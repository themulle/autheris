namespace Autheris.Api.Endpoints;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Governance.Analysis;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

public static partial class WebSqlEndpoints
{
    private const string DryRunNotSupportedMessage = "A dry run analyzes a single statement; it cannot be combined with CALL, view, next or materialize.";
    private const string DryRunUnavailableMessage = "Statement analysis is not available.";

    /// <summary>
    /// <c>dryRun: true</c>: the statement is analyzed by <see cref="IQueryAnalysisService"/> for the caller, exactly as MCP <c>analyze_query</c>
    /// does, and the verdict is returned. No statement is compiled for execution, no source is contacted, no rows and no statement handle are
    /// returned. A denied verdict is an answer (200), not an error.
    /// </summary>
    internal static async Task HandleWebSqlDryRunAsync(
        HttpContext httpContext,
        string sql,
        string? dataSource,
        WebSqlRequestDto bodyDto,
        ILogger logger,
        CancellationToken ct)
    {
        if (Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql) ||
            bodyDto.View is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } ||
            bodyDto.Next != null ||
            bodyDto.Materialize == true)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidQuery, DryRunNotSupportedMessage, ct).ConfigureAwait(false);
            return;
        }

        var analysisService = httpContext.RequestServices?.GetService<IQueryAnalysisService>();
        if (analysisService is null)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status501NotImplemented, ApiErrorCodes.NotImplemented, DryRunUnavailableMessage, ct).ConfigureAwait(false);
            return;
        }

        httpContext.Features.Get<AuditContext>()?.AdditionalDetails["dry_run"] = "true";

        QueryAnalysisResult result;
        try
        {
            result = await analysisService.AnalyzeQueriesAsync(
                [QueryAnalysisItem.FromSql(sql, dataSource: dataSource, name: "dryRun")],
                httpContext.User,
                targetPrincipal: null,
                ct).ConfigureAwait(false);
        }
        catch (HitLStepUpRequiredException ex)
        {
            await ApiProblems.WriteAsync(
                httpContext,
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.StepUpRequired,
                HitLStepUpRequiredException.FixedMessage,
                ct,
                new System.Collections.Generic.Dictionary<string, object?> { ["ticketId"] = ex.TicketId }).ConfigureAwait(false);
            return;
        }
        catch (UnauthorizedAccessException ex)
        {
            logger.LogWarning("WebSQL dry run denied: {ExceptionType}", ex.GetType().Name);
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status403Forbidden, ApiErrorCodes.AccessDenied, "Access denied by governance policy.", ct).ConfigureAwait(false);
            return;
        }

        var verdict = QueryAnalysisVerdict.From(result);
        var cost = result.ValidationReport.CostEstimate;
        var diagnostics = !verdict.Allowed && result.ValidationReport.Diagnostics.Count > 0
            ? result.ValidationReport.Diagnostics
                .Select(static d => new { code = d.Code, message = d.Message, location = d.Location, function = d.Function, construct = d.Construct, hint = d.Hint })
                .ToList()
            : null;

        await Results.Ok(new
        {
            dryRun = true,
            verdict = verdict.Label,
            errorCode = verdict.ErrorCode,
            message = verdict.Message,
            costEstimate = new
            {
                estimatedCost = cost.EstimatedCost,
                maxAllowedCost = cost.MaxAllowedCost,
                isWithinCostLimit = cost.IsWithinCostLimit,
                rowsPerRequest = cost.RowsPerRequest,
                requests = cost.Requests
            },
            indexHints = verdict.Allowed && result.ValidationReport.IndexHints is { Count: > 0 } hints ? hints : null,
            diagnostics
        }).ExecuteAsync(httpContext).ConfigureAwait(false);
    }
}
