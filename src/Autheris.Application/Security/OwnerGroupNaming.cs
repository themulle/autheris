namespace Autheris.Application.Security;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;

/// <summary>
/// The rule of the <c>DataProductAdmin</c> role (ADR-020, OD-44) and of the synchronisation identity: the owner group of a data product is
/// never one the assigning caller belongs to, so assigning an owner never grants the caller the owner's decisions or its owner grant. The
/// caller's complete group resolution is compared; an incomplete resolution cannot show non-membership and refuses. Data Governance is not
/// subject to it: a governance team may own a domain or a product through its own group.
/// </summary>
public static class OwnerGroupNaming
{
    /// <summary>True when <paramref name="caller"/> may not name <paramref name="ownerGroup"/> as an owner group.</summary>
    public static bool IsRefused(SecurityPrincipalContext caller, Sid ownerGroup)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.GroupResolutionStatus != GroupResolutionStatus.Complete)
        {
            return true;
        }

        foreach (var subject in caller.GetEffectiveSubjectSids())
        {
            if (subject.Equals(ownerGroup))
            {
                return true;
            }
        }

        return false;
    }
}
