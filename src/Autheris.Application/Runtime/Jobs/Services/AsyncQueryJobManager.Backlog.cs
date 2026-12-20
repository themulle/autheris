namespace Autheris.Application.Runtime.Jobs.Services;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

public sealed partial class AsyncQueryJobManager
{
    /// <summary>Scratch bytes reserved by running jobs for their result files (guarded by <c>_submitGate</c>).</summary>
    private long _runningScratchBytes;

    private AsyncJobOptions CurrentJobOptions => _jobOptions?.Value ?? _options?.Value?.AsyncJobs ?? new AsyncJobOptions();

    /// <summary>Scratch bytes currently reserved by running jobs.</summary>
    internal long RunningScratchBytes
    {
        get
        {
            lock (_submitGate)
            {
                return _runningScratchBytes;
            }
        }
    }

    /// <summary>
    /// Opens the scratch allowance of a running job: its writes reserve bytes so that finished result files plus all running jobs stay
    /// within <see cref="AsyncJobOptions.MaxScratchBytes"/> (no limit when it is not positive, as at admission).
    /// </summary>
    internal AsyncJobScratchAllowance OpenScratchAllowance() =>
        new(TryReserveScratchBytes, ReleaseScratchBytes, CurrentJobOptions.MaxScratchBytes);

    internal bool TryReserveScratchBytes(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        var maxScratchBytes = CurrentJobOptions.MaxScratchBytes;
        lock (_submitGate)
        {
            if (maxScratchBytes > 0 && bytes > maxScratchBytes - FinishedScratchBytes() - _runningScratchBytes)
            {
                return false;
            }

            _runningScratchBytes += bytes;
            return true;
        }
    }

    internal void ReleaseScratchBytes(long bytes)
    {
        lock (_submitGate)
        {
            _runningScratchBytes = Math.Max(0, _runningScratchBytes - bytes);
        }
    }

    private long FinishedScratchBytes()
    {
        long bytes = 0;
        foreach (var existing in _jobs.Values)
        {
            if (existing.BytesProduced is { } produced)
            {
                bytes += produced;
            }
        }

        return bytes;
    }

    /// <summary>Node, per-user and scratch quota backlog caps: counted and reserved under one gate so concurrent submits cannot overshoot them.</summary>
    private void ReserveBacklog(AsyncJobDescriptor descriptor, string userSid)
    {
        var jobId = descriptor.JobId;
        var jobOpts = CurrentJobOptions;
        var maxQueued = jobOpts.MaxQueuedJobs;
        var maxUserJobs = jobOpts.MaxActiveJobsPerUser;
        var maxScratchBytes = jobOpts.MaxScratchBytes;
        lock (_submitGate)
        {
            var active = 0;
            var userActive = 0;
            // Running jobs count with the bytes their result files have reserved so far.
            long scratchBytes = _runningScratchBytes;
            foreach (var existing in _jobs.Values)
            {
                if (!IsTerminal(existing.State))
                {
                    active++;
                    if (!string.IsNullOrWhiteSpace(userSid) &&
                        !string.IsNullOrWhiteSpace(existing.SubmittedByUserId) &&
                        new Sid(existing.SubmittedByUserId).Equals(new Sid(userSid)))
                    {
                        userActive++;
                    }
                }

                if (existing.BytesProduced is { } bytes)
                {
                    scratchBytes += bytes;
                }
            }

            if (active >= maxQueued)
            {
                throw new AsyncJobQueueLimitExceededException($"The node already has {maxQueued} queued or running async jobs. Retry later.", maxQueued);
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
