namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Cost;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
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
        CancellationToken ct,
        Dictionary<string, object?>? parameters = null,
        string? transport = null,
        IOptions<GatewayOptions>? gatewayOptions = null,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates = TrinoSqlEngine.MaskedAggregateMode.Refuse)
    {
        if (Autheris.Application.Procedures.Services.WebSqlProcedureCallParser.IsCallStatement(sql) ||
            bodyDto.View is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } ||
            bodyDto.Next != null ||
            bodyDto.Materialize == true)
        {
            await ApiProblems.WriteAsync(httpContext, StatusCodes.Status400BadRequest, ApiErrorCodes.InvalidQuery, DryRunNotSupportedMessage, ct).ConfigureAwait(false);
            return;
        }

        // A statement on the semantic surface (semantic.metrics, semantic.<model>, MEASURE()) is planned on its execution path, which the
        // table analysis does not know.
        var semanticService = httpContext.RequestServices?.GetService<ISemanticWebSqlExecutionService>();
        if (semanticService is not null && semanticService.CanHandle(sql))
        {
            httpContext.Features.Get<AuditContext>()?.AdditionalDetails["dry_run"] = "true";
            await HandleSemanticDryRunAsync(httpContext, semanticService, sql, dataSource, parameters, transport, gatewayOptions, maskedAggregates, logger, ct).ConfigureAwait(false);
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
                [QueryAnalysisItem.FromSql(sql, dataSource: dataSource, name: "dryRun", maskedAggregates: maskedAggregates)],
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
            maskedColumns = verdict.MaskedColumns,
            indexHints = verdict.Allowed && result.ValidationReport.IndexHints is { Count: > 0 } hints ? hints : null,
            diagnostics
        }).ExecuteAsync(httpContext).ConfigureAwait(false);
    }

    /// <summary>
    /// The dry run of a semantic statement: planned by <see cref="ISemanticWebSqlExecutionService.DryRunAsync"/> on the execution path
    /// (consent, column access, masking, routing) without reading data. A refusal answers the verdict <c>DENIED</c> with the code and fixed
    /// message the execution of the same statement answers; a failure that is not a refusal (throttling, an unavailable source, a defect) is
    /// answered exactly as the execution answers it.
    /// </summary>
    private static async Task HandleSemanticDryRunAsync(
        HttpContext httpContext,
        ISemanticWebSqlExecutionService semanticService,
        string sql,
        string? dataSource,
        Dictionary<string, object?>? parameters,
        string? transport,
        IOptions<GatewayOptions>? gatewayOptions,
        TrinoSqlEngine.MaskedAggregateMode maskedAggregates,
        ILogger logger,
        CancellationToken ct)
    {
        var securityContext = EndpointSecurity.GetSecurityContext(httpContext);
        var ceiling = WebSqlStatementCost.InstallationCeiling(gatewayOptions?.Value.WebSql?.Cost);
        var request = new GovernedSqlQueryRequest(sql, parameters, dataSource, Transport: transport) { MaskedAggregates = maskedAggregates };

        SemanticWebSqlDryRunResult result;
        try
        {
            result = await semanticService.DryRunAsync(request, httpContext.User, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException && TryDescribeRefusal(ex, out var code, out var message))
        {
            logger.LogWarning("WebSQL semantic dry run refused with {Code} ({ExceptionType}).", code, ex.GetType().Name);
            await Results.Ok(new
            {
                dryRun = true,
                verdict = "DENIED",
                errorCode = code,
                message,
                costEstimate = new
                {
                    estimatedCost = 0,
                    maxAllowedCost = ceiling,
                    isWithinCostLimit = false,
                    rowsPerRequest = (int?)null,
                    requests = (int?)null
                },
                indexHints = (object?)null,
                diagnostics = new[] { new { code, message, location = (object?)null, function = (string?)null, construct = (string?)null, hint = (string?)null } }
            }).ExecuteAsync(httpContext).ConfigureAwait(false);
            return;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await WriteWebSqlErrorAsync(httpContext, ex, logger, ct).ConfigureAwait(false);
            return;
        }

        // The verdict is the execution's: the semantic surface is priced as an aggregation and is not admitted against the statement ceiling.
        await Results.Ok(new
        {
            dryRun = true,
            verdict = "ALLOWED",
            errorCode = (string?)null,
            message = (string?)null,
            costEstimate = new
            {
                estimatedCost = result.EstimatedCost,
                maxAllowedCost = ceiling,
                isWithinCostLimit = result.EstimatedCost <= ceiling,
                rowsPerRequest = (int?)null,
                requests = (int?)null
            },
            indexHints = (object?)null,
            diagnostics = (object?)null,
            semantic = new
            {
                certified = result.Metadata.Certified,
                backend = result.Metadata.Backend,
                enforcement = result.Metadata.Enforcement,
                uncertifiedColumns = result.Metadata.UncertifiedColumns,
                minimumGroupSize = result.Metadata.MinimumGroupSize,
                manifestVersion = result.Metadata.ManifestVersion
            }
        }).ExecuteAsync(httpContext).ConfigureAwait(false);
    }
}
