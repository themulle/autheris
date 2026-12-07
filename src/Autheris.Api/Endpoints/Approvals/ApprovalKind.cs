namespace Autheris.Api.Endpoints.Approvals;

/// <summary>The kinds of reviewable items an approver sees in the one inbox.</summary>
internal enum ApprovalKind
{
    ConsentRequest = 0,
    ManifestProposal = 1,
    ClassificationProposal = 2,
    DbtProposal = 3,
    HitlTicket = 4,
    ProfileAssignment = 5
}

/// <summary>Strict wire mapping of <see cref="ApprovalKind"/> (UPPER_SNAKE values).</summary>
internal static class ApprovalKinds
{
    public const string ConsentRequestWire = "CONSENT_REQUEST";
    public const string ManifestProposalWire = "MANIFEST_PROPOSAL";
    public const string ClassificationProposalWire = "CLASSIFICATION_PROPOSAL";
    public const string DbtProposalWire = "DBT_PROPOSAL";
    public const string HitlTicketWire = "HITL_TICKET";
    public const string ProfileAssignmentWire = "PROFILE_ASSIGNMENT";

    /// <summary>Every kind in wire order.</summary>
    public static readonly ApprovalKind[] All =
    [
        ApprovalKind.ConsentRequest,
        ApprovalKind.ManifestProposal,
        ApprovalKind.ClassificationProposal,
        ApprovalKind.DbtProposal,
        ApprovalKind.HitlTicket,
        ApprovalKind.ProfileAssignment
    ];

    public static string ToWire(ApprovalKind kind) => kind switch
    {
        ApprovalKind.ConsentRequest => ConsentRequestWire,
        ApprovalKind.ManifestProposal => ManifestProposalWire,
        ApprovalKind.ClassificationProposal => ClassificationProposalWire,
        ApprovalKind.DbtProposal => DbtProposalWire,
        ApprovalKind.HitlTicket => HitlTicketWire,
        ApprovalKind.ProfileAssignment => ProfileAssignmentWire,
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    /// <summary>Ordinal, case-sensitive match against the six wire values; numerics, case variants and whitespace are refused.</summary>
    public static bool TryRead(string? raw, out ApprovalKind kind)
    {
        foreach (var candidate in All)
        {
            if (string.Equals(raw, ToWire(candidate), StringComparison.Ordinal))
            {
                kind = candidate;
                return true;
            }
        }

        kind = default;
        return false;
    }
}
