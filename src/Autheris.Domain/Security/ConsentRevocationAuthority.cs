using System.Security.Claims;
using Autheris.Domain.Common;

namespace Autheris.Domain.Security;

public enum ConsentRevocationScope
{
    GranteeOrApproverOnly = 0,
    GovernanceAdmin = 1,
    GatewayAdmin = 2
}

/// <summary>A consent to be replaced was already revoked (<see cref="ConsentRevocationAuthority.RequiresActiveConsents"/>).</summary>
public sealed class ConsentAlreadyRevokedException() : InvalidOperationException("The consent was already revoked.");

/// <summary>
/// Token-bound authorization context required by consent revocation and replacement entry points.
/// It is created either from the caller's token (<see cref="FromPrincipal"/>) or, for a revocation the grant revoke
/// authority already verified, through <see cref="ForVerifiedRevocation"/>. An architecture ratchet allows only the grant
/// revoke authority to call <see cref="ForVerifiedRevocation"/>, so no other code path can mint admin authority.
/// </summary>
public sealed class ConsentRevocationAuthority
{
    internal static readonly ConsentRevocationAuthority GranteeOrApproverInternal =
        new(ConsentRevocationScope.GranteeOrApproverOnly);

    private ConsentRevocationAuthority(ConsentRevocationScope scope, string? verifiedCapacity = null)
    {
        Scope = scope;
        VerifiedCapacity = verifiedCapacity;
    }

    public ConsentRevocationScope Scope { get; }

    /// <summary>
    /// The capacity the grant revoke authority verified (for example <c>ContainerOwner</c>); recorded in the revocation
    /// audit entry. <see langword="null"/> for token-derived authority.
    /// </summary>
    public string? VerifiedCapacity { get; }

    /// <summary>
    /// The replacement is written only when this transaction itself ends the consents: when somebody else ended one of them before, it fails with
    /// <see cref="ConsentAlreadyRevokedException"/> and writes nothing, so that decision is not replaced by an older consent.
    /// </summary>
    public bool RequiresActiveConsents { get; private init; }

    /// <summary>The same authority with <see cref="RequiresActiveConsents"/>.</summary>
    public ConsentRevocationAuthority RequiringActiveConsents() => new(Scope, VerifiedCapacity) { RequiresActiveConsents = true };

    /// <summary>The capacity recorded in the revocation audit entry for a revocation performed with this authority.</summary>
    public string DescribeCapacity(bool isAdmin, bool isGranteeSelf) =>
        VerifiedCapacity
        ?? (isAdmin ? Scope.ToString() : isGranteeSelf ? "Grantee" : "Approver");

    /// <summary>
    /// Authority for a revocation that the grant revoke authority already authorized (grantee, container owner member, governance, or IT
    /// for grants it may decide). Only the grant revoke authority may call this (architecture ratchet); never derive it from caller input.
    /// </summary>
    public static ConsentRevocationAuthority ForVerifiedRevocation(string capacity)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(capacity);
        return new(ConsentRevocationScope.GovernanceAdmin, verifiedCapacity: capacity);
    }

    public static ConsentRevocationAuthority FromPrincipal(ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return GranteeOrApproverInternal;
        }

        if (GatewayAdminPolicy.IsGatewayAdmin(principal))
        {
            return new ConsentRevocationAuthority(ConsentRevocationScope.GatewayAdmin);
        }

        foreach (var raw in principal.GetUserRoles())
        {
            // Only the unprefixed role counts; a prefixed value grants nothing.
            if (GatewayRoleExtensions.TryParseGlobalRole(raw, out var role) && role == GatewayRole.GovernanceAdmin)
            {
                return new ConsentRevocationAuthority(ConsentRevocationScope.GovernanceAdmin);
            }
        }

        return GranteeOrApproverInternal;
    }

    /// <summary>True when the authority may act as an administrator (governance or IT) on any consent.</summary>
    public bool AllowsAdmin() => Scope is ConsentRevocationScope.GatewayAdmin or ConsentRevocationScope.GovernanceAdmin;
}
