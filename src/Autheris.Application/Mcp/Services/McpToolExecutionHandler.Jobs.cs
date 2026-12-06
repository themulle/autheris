namespace Autheris.Application.Mcp.Services;

using System;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;

/// <summary>
/// The async query job tools. They call the job manager the HTTP job endpoints use (same backlog caps, row and time bounds, metering
/// and owner isolation); a job result is never returned through MCP, only its handle and HTTP download route.
/// </summary>
public sealed partial class McpToolExecutionHandler
{
    private const string JobsRoute = "/api/v1/jobs";

    /// <summary>Retry hint of a refused submit; the HTTP endpoint answers the same limit with <c>Retry-After: 30</c>.</summary>
    private const int JobQueueRetryAfterSeconds = 30;

    // The identity refusals of the job manager's submit (every other security exception keeps the shared governed mapping).
    private const string OwnerUnresolvableCode = "ASYNC_JOB_OWNER_UNRESOLVABLE";
    private const string GroupsDegradedCode = "AUTH_GROUPS_DEGRADED";

    private async Task<string> ExecuteQueryJobToolAsync(
        string toolName,
        JsonElement root,
        ClaimsPrincipal userPrincipal,
        TenantId tenantId,
        CancellationToken ct)
    {
        // Without the job manager (async jobs not hosted) the tools answer like an unknown tool, never revealing the feature.
        if (_jobManager is null || _switches is { AsyncJobsEnabled: false })
        {
            return McpToolError.Serialize(McpErrorCodes.ToolNotAvailable, string.Empty);
        }

        try
        {
            if (string.Equals(toolName, McpDatasetTools.SubmitQueryJob, StringComparison.OrdinalIgnoreCase))
            {
                return await SubmitQueryJobAsync(root, userPrincipal, tenantId, ct).ConfigureAwait(false);
            }

            // Owner check first: an unknown, malformed, foreign-owner and foreign-tenant job id all answer JOB_NOT_FOUND.
            var owner = AsyncJobOwner.Resolve(userPrincipal);
            if (owner is null || !TryReadJobId(root, out var jobId))
            {
                return McpToolError.Serialize(McpErrorCodes.JobNotFound, string.Empty);
            }

            var job = await _jobManager.GetJobAsync(jobId, tenantId, owner, ct).ConfigureAwait(false);
            if (job is null)
            {
                return McpToolError.Serialize(McpErrorCodes.JobNotFound, string.Empty);
            }

            if (string.Equals(toolName, McpDatasetTools.GetQueryJob, StringComparison.OrdinalIgnoreCase))
            {
                return JsonSerializer.Serialize(JobStatus(job), JsonOpts);
            }

            var cancelled = await _jobManager.CancelJobAsync(jobId, tenantId, owner, ct).ConfigureAwait(false);
            var after = cancelled ? await _jobManager.GetJobAsync(jobId, tenantId, owner, ct).ConfigureAwait(false) : job;
            return JsonSerializer.Serialize(new
            {
                jobId,
                cancelled,
                state = (after ?? job).State.ToString(),
            }, JsonOpts);
        }
        catch (ClusterStateUnavailableException)
        {
            return McpToolError.Serialize(McpErrorCodes.NotAvailable, string.Empty);
        }
        catch (ArgumentException)
        {
            // A job id the manager refuses (path characters) is answered like an unknown one.
            return McpToolError.Serialize(
                string.Equals(toolName, McpDatasetTools.SubmitQueryJob, StringComparison.OrdinalIgnoreCase) ? McpErrorCodes.InvalidParams : McpErrorCodes.JobNotFound,
                string.Empty);
        }
    }

    private async Task<string> SubmitQueryJobAsync(JsonElement root, ClaimsPrincipal userPrincipal, TenantId tenantId, CancellationToken ct)
    {
        var sql = root.TryGetProperty("sql", out var sqlProp) && sqlProp.ValueKind == JsonValueKind.String ? sqlProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(sql))
        {
            return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Missing required argument 'sql'.");
        }

        var format = "json";
        if (root.TryGetProperty("format", out var formatProp) && formatProp.ValueKind != JsonValueKind.Null)
        {
            if (formatProp.ValueKind != JsonValueKind.String || !AsyncQueryJobFormat.TryNormalize(formatProp.GetString(), out format))
            {
                return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Argument 'format' must be 'json' or 'csv'.");
            }
        }

        var request = new AsyncQueryJobRequest(sql, format);
        if (root.TryGetProperty("maxRows", out var maxRowsProp) && maxRowsProp.ValueKind != JsonValueKind.Null)
        {
            if (!maxRowsProp.TryGetInt32(out var maxRows) || maxRows < 1)
            {
                return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Argument 'maxRows' must be a positive integer.");
            }

            // The job manager bounds it by the server limit; a client value can only narrow it.
            request = request with { MaxRows = maxRows };
        }

        // Like the HTTP submit, the step-up ticket comes only from the server-side ticket context (the guardrail's approval ticket or the
        // ticket header), never from a tool argument read here; the worker consumes it for this caller and statement.
        request = request with { StepUpTicketId = _stepUpTicketContext?.SuppliedTicketId };

        AsyncJobDescriptor job;
        try
        {
            job = await _jobManager!.SubmitJobAsync(request, userPrincipal, tenantId, DataSourceTransportFlags.Mcp, ct).ConfigureAwait(false);
        }
        catch (AsyncJobInvalidFormatException)
        {
            return McpToolError.Serialize(McpErrorCodes.InvalidParams, "Argument 'format' must be 'json' or 'csv'.");
        }
        catch (AsyncJobQueueLimitExceededException)
        {
            return McpToolError.Serialize(new McpToolErrorBody(McpErrorCodes.JobQueueLimitExceeded, string.Empty) { RetryAfterSeconds = JobQueueRetryAfterSeconds });
        }
        catch (AsyncJobQueueStoppedException)
        {
            return McpToolError.Serialize(McpErrorCodes.NotAvailable, string.Empty);
        }
        catch (GatewaySecurityException ex) when (ex.ErrorCode is OwnerUnresolvableCode or GroupsDegradedCode)
        {
            // An identity without a resolvable owner or with degraded group resolution cannot own a job (fixed answer, no reason text).
            return McpToolError.Serialize(McpErrorCodes.Forbidden, string.Empty);
        }

        // A handle only: the rows are written to the job's result file and downloaded over HTTP, never returned here.
        return JsonSerializer.Serialize(new
        {
            jobId = job.JobId,
            state = job.State.ToString(),
            createdAt = job.CreatedAt,
            statusUrl = $"{JobsRoute}/{job.JobId}/status",
            resultDownloadUrl = $"{JobsRoute}/{job.JobId}/result",
            next = $"Call {McpDatasetTools.GetQueryJob} with this jobId until state is Completed, then download resultDownloadUrl over HTTP with the same bearer token.",
        }, JsonOpts);
    }

    private static object JobStatus(AsyncJobDescriptor job) => new
    {
        jobId = job.JobId,
        state = job.State.ToString(),
        createdAt = job.CreatedAt,
        startedAt = job.StartedAt,
        completedAt = job.CompletedAt,
        rowsProduced = job.RowsProduced,
        bytesProduced = job.BytesProduced,

        // The persisted message is already the fixed message of a stable code (the worker never stores exception text).
        errorMessage = job.State is AsyncJobState.Failed or AsyncJobState.Cancelled ? job.ErrorMessage : null,
        errorCode = job.State == AsyncJobState.Failed ? job.ErrorCode : null,

        // The job is resolved for its owner only, so the step-up challenge never reaches another caller.
        ticketId = job.State == AsyncJobState.Failed ? job.StepUpTicketId : null,
        resultDownloadUrl = job.State == AsyncJobState.Completed ? $"{JobsRoute}/{job.JobId}/result" : null,
    };

    /// <summary>Job ids are GUIDs (format D); anything else cannot name a job and is not passed on.</summary>
    private static bool TryReadJobId(JsonElement root, out string jobId)
    {
        jobId = string.Empty;
        if (!root.TryGetProperty("jobId", out var prop) || prop.ValueKind != JsonValueKind.String ||
            !Guid.TryParseExact(prop.GetString(), "D", out var parsed))
        {
            return false;
        }

        jobId = parsed.ToString("D");
        return true;
    }
}
