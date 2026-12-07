namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

public sealed partial class AsyncQueryJobManager
{
    /// <summary>Per-tenant, per-user and scratch quota backlog caps: counted and reserved under one gate so concurrent submits cannot overshoot them.</summary>
    private void ReserveBacklog(AsyncJobDescriptor descriptor, TenantId tenantId, string userSid)
    {
        var jobId = descriptor.JobId;
        var jobOpts = _jobOptions?.Value ?? _options?.Value?.AsyncJobs ?? new AsyncJobOptions();
        var maxQueued = jobOpts.MaxQueuedJobsPerTenant;
        var maxUserJobs = jobOpts.MaxActiveJobsPerUser;
        var maxScratchBytes = jobOpts.MaxScratchBytes;
        lock (_submitGate)
        {
            var active = 0;
            var userActive = 0;
            long scratchBytes = 0;
            foreach (var existing in _jobs.Values)
            {
                if (!IsTerminal(existing.State))
                {
                    if (string.Equals(existing.TenantId, tenantId.Value, StringComparison.Ordinal))
                    {
                        active++;
                    }
                    if (!string.IsNullOrWhiteSpace(userSid) &&
                        !string.IsNullOrWhiteSpace(existing.SubmittedByUserId) &&
                        new Sid(existing.SubmittedByUserId).Equals(new Sid(userSid)))
                    {
                        userActive++;
                    }
                }

                if (existing.BytesProduced is { } bytes && string.Equals(existing.TenantId, tenantId.Value, StringComparison.Ordinal))
                {
                    scratchBytes += bytes;
                }
            }

            if (active >= maxQueued)
            {
                throw new AsyncJobQueueLimitExceededException(maxQueued);
            }

            if (maxUserJobs > 0 && userActive >= maxUserJobs)
            {
                throw new AsyncJobQueueLimitExceededException("The user has reached the maximum number of queued or running async jobs. Retry later.", maxUserJobs);
            }

            if (maxScratchBytes > 0 && scratchBytes >= maxScratchBytes)
            {
                throw new AsyncJobQueueLimitExceededException("The scratch disk quota for async job results has been exceeded. Retry later.", (int)Math.Min(int.MaxValue, maxScratchBytes));
            }

            _jobs[jobId] = descriptor;
        }
    }
}
