namespace Autheris.Domain.Options;

/// <summary>Server-side bounds of asynchronous query jobs. Client-supplied timeout and row count never exceed them (SR-H-05).</summary>
public sealed class AsyncJobOptions
{
    /// <summary>Configuration section the options are bound from (standalone and through <see cref="GatewayOptions.AsyncJobs"/>).</summary>
    public const string SectionName = "Gateway:AsyncJobs";

    /// <summary>Maximum number of jobs this node executes in parallel.</summary>
    public int MaxConcurrentJobs { get; init; } = 4;

    /// <summary>Absolute directory for job result files; null uses ContentRoot/scratch/jobs (the Helm chart sets a path on its writable /tmp volume).</summary>
    public string? ScratchDirectory { get; init; }

    /// <summary>True when <see cref="ScratchDirectory"/> is a volume shared by all replicas, so any node can serve a result written by another.</summary>
    public bool SharedScratchDirectory { get; init; }

    /// <summary>Maximum number of queued plus running jobs on this node; further submits are rejected (HTTP 429).</summary>
    public int MaxQueuedJobs { get; init; } = 50;

    /// <summary>Maximum number of queued plus running jobs of one user (by SID/owner); further submits are rejected (HTTP 429).</summary>
    public int MaxActiveJobsPerUser { get; init; } = 10;

    /// <summary>Maximum total scratch bytes used by job result files; when exceeded, further submits are rejected (HTTP 429).</summary>
    public long MaxScratchBytes { get; init; } = 1_073_741_824; // 1 GB

    /// <summary>Timeout applied when the client supplies none (or a non-positive one).</summary>
    public int DefaultTimeoutSeconds { get; init; } = 300;

    /// <summary>Upper bound for a client-supplied timeout.</summary>
    public int MaxTimeoutSeconds { get; init; } = 900;

    /// <summary>How often finished jobs and their result files are purged.</summary>
    public int PurgeIntervalMinutes { get; init; } = 15;

    /// <summary>How long a finished job and its result file are kept.</summary>
    public int RetentionHours { get; init; } = 24;
}
