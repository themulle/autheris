namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using System.IO;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>Mapping between a job descriptor and its cluster record.</summary>
public sealed partial class AsyncQueryJobManager
{
    private AsyncJobClusterRecord ToRecord(AsyncJobDescriptor d) => new(
        d.JobId,
        d.SubmittedByUserId,
        d.Format,
        d.State,
        d.CreatedAt,
        d.StartedAt,
        d.CompletedAt,
        d.RowsProduced,
        d.BytesProduced,
        d.ErrorMessage,
        string.IsNullOrWhiteSpace(d.ResultFilePath) ? null : Path.GetFileName(d.ResultFilePath),
        _node.NodeId,
        d.SubmittedByGroupSids,
        d.SubmittedByRoles,
        d.SubmittedByScopes,
        d.SubmittedGovernanceEpoch,
        d.TargetTables,
        d.SubmittedGroupResolutionComplete,
        d.SubmittedTableSnapshots,
        d.ErrorCode,
        d.StepUpTicketId,
        d.Truncated) { StaleAsOf = d.StaleAsOf };

    private AsyncJobDescriptor ToDescriptor(AsyncJobClusterRecord record)
    {
        var descriptor = new AsyncJobDescriptor(
            record.JobId,
            record.OwnerSid,
            Query: string.Empty,
            record.Format,
            record.State,
            record.CreatedAt,
            record.StartedAt,
            record.CompletedAt,
            ResultFilePath: null,
            record.RowsProduced,
            record.BytesProduced,
            record.ErrorMessage,
            SubmittedByGroupSids: record.SubmittedByGroupSids,
            SubmittedByRoles: record.SubmittedByRoles,
            SubmittedByScopes: record.SubmittedByScopes,
            SubmittedGovernanceEpoch: record.SubmittedGovernanceEpoch,
            TargetTables: record.TargetTables,
            SubmittedGroupResolutionComplete: record.SubmittedGroupResolutionComplete,
            SubmittedTableSnapshots: record.SubmittedTableSnapshots,
            ErrorCode: record.ErrorCode,
            StepUpTicketId: record.StepUpTicketId,
            Truncated: record.Truncated) { StaleAsOf = record.StaleAsOf };

        // The owner node vanished without a terminal write: computed, never persisted.
        var jobs = _jobOptions?.Value ?? _options?.Value?.AsyncJobs ?? new AsyncJobOptions();
        var deadline = record.CreatedAt + TimeSpan.FromSeconds(Math.Max(1, jobs.MaxTimeoutSeconds)) + OwnerLostGrace;
        if (record.State is AsyncJobState.Queued or AsyncJobState.Running && _time.GetUtcNow() > deadline)
        {
            return descriptor with { State = AsyncJobState.Failed, CompletedAt = deadline, ErrorMessage = "job owner node lost" };
        }

        return descriptor;
    }
}
