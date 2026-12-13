namespace Autheris.Application.Runtime.Jobs.Services;

/// <summary>
/// Cluster broadcast asking the node that runs a job to cancel it. The owner never trusts it blindly: the
/// requester is verified against its local job entry before anything is cancelled.
/// </summary>
public sealed record AsyncJobCancelSignal(string JobId, string RequesterSid)
{
    public const string Channel = "asyncjob:v2:cancel";
}
