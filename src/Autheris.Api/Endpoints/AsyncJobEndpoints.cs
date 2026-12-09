namespace Autheris.Api.Endpoints;

using Autheris.Domain.Options.DataSources;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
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
        var group = app.MapGroup("/api/v1")
            .WithIngressTransport(DataSourceTransportFlags.WebSql)
            .AddEndpointFilter(async (context, next) =>
            {
                if (!IsAsyncJobsEnabled(context.HttpContext))
                {
                    return JobNotFound(context.HttpContext);
                }

                return await next(context).ConfigureAwait(false);
            });

        group.MapPost("/jobs/query", SubmitJobHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobSubmitted)
            .WithIdempotencyKey();

        group.MapGet("/jobs", ListJobsHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.AsyncJobStatusRead);

        group.MapGet("/jobs/{jobId}", GetJobStatusHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.AsyncJobStatusRead);

        group.MapGet("/jobs/{jobId}/result", DownloadJobResultHandler)
            .RequireAuthorization()
            .WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobDownloaded);

        group.MapDelete("/jobs/{jobId}", async (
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

            return cancelled ? Results.NoContent() : JobNotFound(httpContext);
        }).RequireAuthorization().WithAudit(AuditLevel.Delegated, AuditEventTypes.AsyncJobCancelled);

        return app;
    }

    private static bool IsAsyncJobsEnabled(HttpContext httpContext)
    {
        var switches = httpContext.RequestServices?.GetService<IReadPathSwitches>();
        return switches?.AsyncJobsEnabled ?? true;
    }

    /// <summary>The job of its owner; another caller's job answers 404 and never shows its error code or step-up ticket.</summary>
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
            return JobNotFound(httpContext);
        }

        // the job's row limit cut rows that existed: the same header as the synchronous channels.
        if (job.Truncated)
        {
            httpContext.Response.Headers["X-Autheris-Truncated"] = "true";
        }

        AsyncOperationPolling.SetRetryAfterWhileActive(httpContext, IsActive(job.State));
        return Results.Ok(ToResponse(job));
    }

    /// <summary>
    /// The caller's own jobs (newest first), optionally filtered by <c>state</c>, paged with <c>cursor</c> and <c>limit</c>. Only jobs of the
    /// request tenant submitted by the caller are listed; the cursor is bound to the caller, the route and the filter.
    /// </summary>
    internal static async Task<IResult> ListJobsHandler(
        IAsyncQueryJobManager jobManager,
        HttpContext httpContext,
        CancellationToken ct)
    {
        AsyncJobState? state = null;
        if (httpContext.Request.Query.TryGetValue("state", out var rawState))
        {
            if (rawState.Count != 1 || !EnumWireFormat.TryParse<AsyncJobState>(rawState[0], out var parsed))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Supported state values: QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED.", httpContext);
            }

            state = parsed;
        }

        if (!InMemoryListPaging.TryRead(httpContext, ListRouteId, out var paging, out var pagingProblem))
        {
            return pagingProblem!;
        }

        var tenantId = EndpointSecurity.GetRequestTenant(httpContext);
        var userSid = AsyncJobOwner.Resolve(httpContext.User);
        if (string.IsNullOrWhiteSpace(userSid))
        {
            return ApiProblems.Unauthorized(detail: "An authenticated caller identity is required.", httpContext: httpContext);
        }

        IReadOnlyList<AsyncJobDescriptor> jobs;
        try
        {
            jobs = await jobManager.ListOwnJobsAsync(tenantId, userSid, ct).ConfigureAwait(false);
        }
        catch (ClusterStateUnavailableException)
        {
            return StateUnavailable(httpContext);
        }

        var selected = state is { } wanted ? jobs.Where(j => j.State == wanted) : jobs;
        var page = paging.Slice(selected, ListKey, ToResponse);
        return Results.Ok(page);
    }

    internal const string ListRouteId = "jobs.list";

    /// <summary>Newest first under an ordinal key: the inverted creation ticks, then the id.</summary>
    private static string ListKey(AsyncJobDescriptor job) =>
        (DateTimeOffset.MaxValue.UtcTicks - job.CreatedAt.UtcTicks).ToString("D19", System.Globalization.CultureInfo.InvariantCulture) + "|" + job.JobId;

    private static bool IsActive(AsyncJobState state) => state is AsyncJobState.Queued or AsyncJobState.Running;

    /// <summary>The operation shape of a job: <c>result</c> only once it completed, <c>cancel</c> only while it is queued or running.</summary>
    internal static AsyncJobStatusResponse ToResponse(AsyncJobDescriptor job)
    {
        var self = $"{JobsRoute}/{job.JobId}";
        var links = new AsyncOperationLinks(
            Self: self,
            Result: job.State == AsyncJobState.Completed ? self + "/result" : null,
            Cancel: IsActive(job.State) ? self : null);

        return new AsyncJobStatusResponse(
            Id: job.JobId,
            Kind: AsyncOperationKind.QueryJob,
            State: job.State,
            CreatedAt: job.CreatedAt,
            Links: links,
            StartedAt: job.StartedAt,
            CompletedAt: job.CompletedAt,
            RowsProduced: job.RowsProduced,
            BytesProduced: job.BytesProduced,
            ErrorMessage: job.ErrorMessage,
            ErrorCode: job.State == AsyncJobState.Failed ? job.ErrorCode : null,
            // The job is resolved for its owner only: the step-up ticket never reaches another caller.
            TicketId: job.State == AsyncJobState.Failed ? job.StepUpTicketId : null,
            Truncated: job.Truncated);
    }

    private const string JobsRoute = "/api/v1/jobs";

    internal static async Task<IResult> SubmitJobHandler(
        AsyncQueryJobRequest request,
        IAsyncQueryJobManager jobManager,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!AsyncQueryJobFormat.TryNormalize(request.Format, out _))
        {
            return InvalidFormatProblem(httpContext);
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
            return InvalidFormatProblem(httpContext);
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
            return ApiProblems.ServiceUnavailable(detail: "The async job queue is not accepting jobs: the gateway is shutting down. Retry later.", httpContext: httpContext);
        }
        catch (AsyncJobQueueLimitExceededException)
        {
            const int retryAfterSeconds = 30;
            return ApiProblems.TooManyRequests(
                ApiErrorCodes.TooManyRequests,
                "The tenant has reached the maximum number of queued or running async jobs. Retry later.",
                httpContext,
                retryAfterSeconds,
                new Dictionary<string, object?> { ["retryAfterSeconds"] = retryAfterSeconds });
        }

        MarkDomainAudited(httpContext);

        var response = ToResponse(job);
        AsyncOperationPolling.SetRetryAfterWhileActive(httpContext, IsActive(job.State));
        return Results.Accepted(response.Links.Self, response);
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
                return ApiProblems.ServiceUnavailable(detail: "Async job result re-authorization services are unavailable.", httpContext: httpContext);
            }

            stream = AsyncQueryJobManager.IsWellFormedJobId(jobId)
                ? await jobManager.GetJobResultStreamAsync(jobId, tenantId, httpContext.User, pdp, metadataRepo, sqlEngine, ct).ConfigureAwait(false)
                : null;

            if (stream == null)
            {
                return JobNotFound(httpContext);
            }

            job = await jobManager.GetJobAsync(jobId, tenantId, userSid, ct).ConfigureAwait(false);
        }
        catch (Autheris.Domain.Exceptions.GatewayForbiddenException ex)
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            return ApiProblems.Problem(StatusCodes.Status403Forbidden, ex.ErrorCode, "Access to async job result is denied by governance policy.", httpContext);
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
            return ApiProblems.Problem(
                StatusCodes.Status503ServiceUnavailable,
                ex.ErrorCode,
                "The job result is stored on another gateway node and the scratch directory is not shared. Retry later or contact the operator.",
                httpContext);
        }
        catch
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        if (!AsyncQueryJobFormat.TryResolveDownloadMetadata(job?.Format, out var contentType, out var fileExtension))
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            return ApiProblems.Problem(StatusCodes.Status500InternalServerError, AsyncQueryJobFormat.InvalidFormatCode, "The stored async job format is not supported.", httpContext);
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

    private static IResult InvalidFormatProblem(HttpContext httpContext) =>
        ApiProblems.BadRequest(AsyncQueryJobFormat.InvalidFormatCode, "Supported formats are 'json' and 'csv'.", httpContext);

    private static IResult StateUnavailable(HttpContext httpContext)
    {
        httpContext.Response.Headers.RetryAfter = "5";
        return ApiProblems.ServiceUnavailable(detail: "The shared job state is temporarily unavailable. Retry later.", httpContext: httpContext);
    }

    /// <summary>One answer for an unknown, malformed, foreign or disabled job: nothing tells them apart.</summary>
    private static IResult JobNotFound(HttpContext httpContext) =>
        ApiProblems.NotFound(detail: "The job was not found.", httpContext: httpContext);

    /// <summary>
    /// Delegated audit routes: the job manager has written the ALLOW audit record (fail-closed), so the central
    /// middleware must not write a second one. Denials and failures are NOT marked and stay with the middleware.
    /// </summary>
    private static void MarkDomainAudited(HttpContext httpContext) =>
        httpContext.Features.Get<AuditContext>()?.MarkHandled();
}
