namespace Autheris.Domain.Model;

using System.Collections.Generic;
using System.Linq;

/// <summary>
/// The one rule for what a grantee may revoke of their own grants: access that was given to them may be given up, a restriction
/// directed at them may not be lifted by them. Only an <see cref="ConsentEffect.Allow"/> consent qualifies. The restrictions an Allow
/// consent carries itself (column rules, row filters, masks) only bound that consent's own access and never limit access from other
/// grants, so giving up an Allow consent never widens access. Owner, deputy and governance authority are decided elsewhere and
/// do not use this rule. The grant revoke authority and the revoke transaction of the repository both apply it.
/// </summary>
public static class GranteeRevocationRule
{
    /// <summary>True when a grantee may revoke a consent with this effect.</summary>
    public static bool Permits(ConsentEffect effect) => effect == ConsentEffect.Allow;

    /// <summary>True when a grantee may revoke this consent.</summary>
    public static bool Permits(Consent grant) => Permits(grant.Effect);

    /// <summary>True when a grantee may revoke every one of these consents (for example a profile assignment); an empty list is false.</summary>
    public static bool PermitsAll(IReadOnlyCollection<Consent> grants) => grants.Count > 0 && grants.All(Permits);
}
