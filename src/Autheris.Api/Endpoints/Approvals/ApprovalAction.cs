namespace Autheris.Api.Endpoints.Approvals;

/// <summary>The two outcomes of a review decision on any reviewable item.</summary>
internal enum ApprovalAction
{
    Approve = 0,
    Reject = 1
}

/// <summary>Strict wire parsing of <see cref="ApprovalAction"/>.</summary>
internal static class ApprovalActions
{
    public const string ApproveWire = "APPROVE";
    public const string RejectWire = "REJECT";

    /// <summary>
    /// Ordinal, case-sensitive match against <c>APPROVE</c> and <c>REJECT</c>. A missing value, numerics, case variants and
    /// whitespace are refused; there is no default.
    /// </summary>
    public static bool TryRead(string? raw, out ApprovalAction action)
    {
        if (string.Equals(raw, ApproveWire, StringComparison.Ordinal))
        {
            action = ApprovalAction.Approve;
            return true;
        }

        if (string.Equals(raw, RejectWire, StringComparison.Ordinal))
        {
            action = ApprovalAction.Reject;
            return true;
        }

        action = default;
        return false;
    }
}
