namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using Autheris.Api.Extensions;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

public static class AsyncJobEndpoints
{
    public static IEndpointRouteBuilder MapAsyncJobEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/jobs")
            .WithIngressTransport(DataSourceTransportFlags.WebSql)
            .AddEndpointFilter(async (context, next) =>
            {
                if (!IsAsyncJobsEnabled(context.HttpContext))
                {
                    return Results.NotFound();
                }

                return await next(context).ConfigureAwait(false);
            });

        group.MapPost("/query", SubmitJobHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobSubmitted);

        group.MapGet("/{jobId}/status", GetJobStatusHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.AsyncJobStatusRead);

        group.MapGet("/{jobId}/result", DownloadJobResultHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobDownloaded);

        group.MapDelete("/{jobId}", async (
            string jobId,
            IAsyncQueryJobManager jobManager,
            HttpContext httpContext,
            CancellationToken ct) =>
        {
            var tenantId = EndpointSecurity.GetRequestTenant(httpContext);
            var userSid = AsyncJobOwner.Resolve(httpContext.User) ?? string.Empty;

            bool cancelled;
            try
            {
                // A malformed id (blank, path separators) names no job: it answers like an unknown job instead of reaching the manager's guard.
                cancelled = AsyncQueryJobManager.IsWellFormedJobId(jobId)
                    && await jobManager.CancelJobAsync(jobId, tenantId, userSid, ct).ConfigureAwait(false);
            }
            catch (ClusterStateUnavailableException)
            {
                return StateUnavailable(httpContext);
            }

            if (cancelled)
            {
                MarkDomainAudited(httpContext);
            }

            return cancelled ? Results.NoContent() : Results.NotFound();
        }).RequireAuthorization().WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobCancelled);

        return app;
    }

    private static bool IsAsyncJobsEnabled(HttpContext httpContext)
    {
        var switches = httpContext.RequestServices?.GetService<IReadPathSwitches>();
        return switches?.AsyncJobsEnabled ?? true;
    }

    /// <summary>The job status of its owner; another caller's job answers 404 and never shows its error code or step-up ticket.</summary>
    internal static async Task<IResult> GetJobStatusHandler(
        string jobId,
        IAsyncQueryJobManager jobManager,
        HttpContext httpContext,
        CancellationToken ct)
    {
        var tenantId = EndpointSecurity.GetRequestTenant(httpContext);
        var userSid = AsyncJobOwner.Resolve(httpContext.User) ?? string.Empty;

        AsyncJobDescriptor? job;
        try
        {
            // A malformed id (blank, path separators) names no job: it answers like an unknown job instead of reaching the manager's guard.
            job = AsyncQueryJobManager.IsWellFormedJobId(jobId)
                ? await jobManager.GetJobAsync(jobId, tenantId, userSid, ct).ConfigureAwait(false)
                : null;
        }
        catch (ClusterStateUnavailableException)
        {
            return StateUnavailable(httpContext);
        }

        if (job == null)
        {
            return Results.NotFound();
        }

        var downloadUrl = job.State == AsyncJobState.Completed
            ? $"/api/v1/jobs/{job.JobId}/result"
            : null;

        var response = new AsyncJobStatusResponse(
            JobId: job.JobId,
            State: job.State,
            CreatedAt: job.CreatedAt,
            StartedAt: job.StartedAt,
            CompletedAt: job.CompletedAt,
            RowsProduced: job.RowsProduced,
            BytesProduced: job.BytesProduced,
            ErrorMessage: job.ErrorMessage,
            ResultDownloadUrl: downloadUrl,
            ErrorCode: job.State == AsyncJobState.Failed ? job.ErrorCode : null,
            // GetJobAsync resolves the job of its owner only: the step-up ticket never reaches another caller.
            TicketId: job.State == AsyncJobState.Failed ? job.StepUpTicketId : null,
            Truncated: job.Truncated);

        // the job's row limit cut rows that existed: the same header as the synchronous channels.
        if (job.Truncated)
        {
            httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        return Results.Ok(response);
    }

    internal static async Task<IResult> SubmitJobHandler(
        AsyncQueryJobRequest request,
        IAsyncQueryJobManager jobManager,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!AsyncQueryJobFormat.TryNormalize(request.Format, out _))
        {
            return InvalidFormatProblem();
        }

        var tenantId = EndpointSecurity.GetRequestTenant(httpContext);

        // The job runs in a background scope without the request headers: the supplied step-up ticket travels with the queued request.
        var stepUpTicket = httpContext.RequestServices?.GetService<Autheris.Application.Security.IHitLStepUpTicketContext>()?.SuppliedTicketId;
        request = request with { StepUpTicketId = stepUpTicket };

        AsyncJobDescriptor job;
        try
        {
            job = await jobManager.SubmitJobAsync(
                request, httpContext.User, tenantId,
                httpContext.RequestServices?.GetService<Autheris.Application.DataSources.IIngressTransportContext>()?.Current
                    ?? Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
                ct).ConfigureAwait(false);
        }
        catch (AsyncJobInvalidFormatException)
        {
            return InvalidFormatProblem();
        }
        catch (ClusterStateUnavailableException)
        {
            return StateUnavailable(httpContext);
        }
        catch (Exception ex) when (ex is TrinoSqlEngine.Ast.Emit.SqlCostExceededException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException
                                       or TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException)
        {
            return CostRefusal(httpContext, ex);
        }
        catch (AsyncJobQueueStoppedException)
        {
            httpContext.Response.Headers.RetryAfter = "5";
            return Results.Problem(
                statusCode: StatusCodes.Status503ServiceUnavailable,
                title: "The async job queue is not accepting jobs.",
                detail: "The gateway is shutting down. Retry later.");
        }
        catch (AsyncJobQueueLimitExceededException)
        {
            httpContext.Response.Headers.RetryAfter = "30";
            return Results.Problem(
                statusCode: StatusCodes.Status429TooManyRequests,
                title: "Too many queued async jobs.",
                detail: "The tenant has reached the maximum number of queued or running async jobs. Retry later.");
        }

        MarkDomainAudited(httpContext);

        var response = new AsyncJobStatusResponse(
            JobId: job.JobId,
            State: job.State,
            CreatedAt: job.CreatedAt,
            StartedAt: null,
            CompletedAt: null,
            RowsProduced: null,
            BytesProduced: null,
            ErrorMessage: null,
            ResultDownloadUrl: $"/api/v1/jobs/{job.JobId}/result");

        return Results.Accepted($"/api/v1/jobs/{job.JobId}/status", response);
    }

    internal static async Task<IResult> DownloadJobResultHandler(
        string jobId,
        IAsyncQueryJobManager jobManager,
        HttpContext httpContext,
        CancellationToken ct)
    {
        var tenantId = EndpointSecurity.GetRequestTenant(httpContext);
        var userSid = AsyncJobOwner.Resolve(httpContext.User) ?? string.Empty;

        Stream? stream = null;
        AsyncJobDescriptor? job;
        try
        {
            var pdp = httpContext.RequestServices?.GetService<Autheris.Application.Policy.Pdp.IAccessDecisionPoint>();
            var metadataRepo = httpContext.RequestServices?.GetService<Autheris.Application.Common.Interfaces.ITableMetadataRepository>();
            var sqlEngine = httpContext.RequestServices?.GetService<TrinoSqlEngine.ISqlEngine>();
            if (pdp is null || metadataRepo is null)
            {
                return Results.Problem(
                    statusCode: StatusCodes.Status503ServiceUnavailable,
                    title: "Authorization services unavailable.",
                    detail: "Async job result re-authorization services are unavailable.");
            }

            stream = AsyncQueryJobManager.IsWellFormedJobId(jobId)
                ? await jobManager.GetJobResultStreamAsync(jobId, tenantId, httpContext.User, pdp, metadataRepo, sqlEngine, ct).ConfigureAwait(false)
                : null;

            if (stream == null)
            {
                return Results.NotFound();
            }

            job = await jobManager.GetJobAsync(jobId, tenantId, userSid, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.GatewayForbiddenException ex)
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            return Results.Problem(
                statusCode: StatusCodes.Status403Forbidden,
                title: "Access to async job result is denied.",
                detail: "Access to async job result is denied by governance policy.",
                extensions: new Dictionary<string, object?> { ["code"] = ex.ErrorCode });
        }
        catch (ClusterStateUnavailableException)
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            return StateUnavailable(httpContext);
        }
        catch (AsyncJobResultUnavailableException ex)
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            httpContext.Response.Headers.RetryAfter = "5";
            return Results.Problem(
                statusCode: StatusCodes.Status503ServiceUnavailable,
                title: "The job result is not available on this node.",
                detail: "The job result is stored on another gateway node and the scratch directory is not shared. Retry later or contact the operator.",
                extensions: new Dictionary<string, object?> { ["code"] = ex.ErrorCode });
        }
        catch
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        if (!AsyncQueryJobFormat.TryResolveDownloadMetadata(job?.Format, out var contentType, out var fileExtension))
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            return Results.Problem(
                statusCode: StatusCodes.Status500InternalServerError,
                title: "Unsupported stored job result format.",
                detail: "The stored async job format is not supported.",
                extensions: new Dictionary<string, object?> { ["code"] = AsyncQueryJobFormat.InvalidFormatCode });
        }

        MarkDomainAudited(httpContext);
        var fileName = $"query-result-{jobId}{fileExtension}";
        if (job?.Truncated == true)
        {
            httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        return Results.File(stream!, contentType, fileDownloadName: fileName);
    }

    /// <summary>The job's client SQL was refused by the cost gate at submit (no job exists): the same codes and fixed texts as WebSQL.</summary>
    private static IResult CostRefusal(HttpContext httpContext, Exception ex)
    {
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(ex, out var mapped);
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.RecordOutcome(mapped);
        Dictionary<string, object?>? ext = new(StringComparer.Ordinal);
        SqlErrorResponse.AddFigureExtensions(ref ext, httpContext, ex, mapped);
        if (ex is TrinoSqlEngine.Ast.Emit.SqlQuotaUnavailableException)
        {
            httpContext.Response.Headers.RetryAfter = "5";
        }

        return Autheris.Api.Errors.ApiProblems.Problem(mapped.Status, mapped.Code, mapped.Title, httpContext, mapped.Title, ext);
    }

    private static IResult InvalidFormatProblem() =>
        Results.Problem(
            statusCode: StatusCodes.Status400BadRequest,
            title: "Invalid query result format.",
            detail: "Supported formats are 'json' and 'csv'.",
            extensions: new Dictionary<string, object?> { ["code"] = AsyncQueryJobFormat.InvalidFormatCode });

    private static IResult StateUnavailable(HttpContext httpContext)
    {
        httpContext.Response.Headers.RetryAfter = "5";
        return Results.Problem(
            statusCode: StatusCodes.Status503ServiceUnavailable,
            title: "The shared job state is temporarily unavailable.",
            detail: "The cluster state store could not be reached. Retry later.");
    }

    /// <summary>
    /// Delegated audit routes: the job manager has written the ALLOW audit record (fail-closed), so the central
    /// middleware must not write a second one. Denials and failures are NOT marked and stay with the middleware.
    /// </summary>
    private static void MarkDomainAudited(HttpContext httpContext) =>
        httpContext.Features.Get<AuditContext>()?.MarkHandled();
}
