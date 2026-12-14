namespace Autheris.Application.Runtime.Jobs.Services;

using System;

/// <summary>The async job limit of queued and running jobs is reached (the endpoint answers HTTP 429).</summary>
public sealed class AsyncJobQueueLimitExceededException : Exception
{
    public AsyncJobQueueLimitExceededException(int limit)
        : base($"The gateway already has {limit} queued or running async jobs. Retry later.")
    {
        Limit = limit;
    }

    public AsyncJobQueueLimitExceededException(string message, int limit)
        : base(message)
    {
        Limit = limit;
    }

    public int Limit { get; }
}
