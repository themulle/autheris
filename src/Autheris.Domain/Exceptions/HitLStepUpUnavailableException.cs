namespace Autheris.Domain.Exceptions;

/// <summary>
/// A Human-in-the-Loop step-up ticket cannot be issued or redeemed because the shared cluster state that guarantees
/// single use across replicas is unreachable. The request fails closed with HTTP 503 and <c>Retry-After</c>; an approved
/// ticket is not consumed and can be redeemed once the cluster state is reachable again.
/// </summary>
public sealed class HitLStepUpUnavailableException : Exception
{
    public const string Code = "STEP_UP_UNAVAILABLE";
    public const string FixedMessage = "Human-in-the-loop step-up approval is temporarily unavailable. Retry later.";

    /// <summary>The retry hint in seconds the HTTP surfaces send as <c>Retry-After</c>.</summary>
    public const int DefaultRetryAfterSeconds = 5;

    public HitLStepUpUnavailableException()
        : base(FixedMessage)
    {
    }

    public HitLStepUpUnavailableException(Exception? innerException)
        : base(FixedMessage, innerException)
    {
    }

    public string ErrorCode => Code;

    public int RetryAfterSeconds => DefaultRetryAfterSeconds;
}
