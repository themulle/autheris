namespace Autheris.Application.Policy.Explain;

using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>The inputs every channel hands to <see cref="IDecisionTraceAudienceResolver"/>, computed in one place.</summary>
internal static class DecisionTraceAudiences
{
    /// <summary>True when the decision carries a scope clearance or the caller's own token holds a restricted scope.</summary>
    internal static bool RestrictedScopeHeld(SecurityPrincipalContext caller, TableAccessDecision decision) =>
        decision.ScopeClearance is not null
        || (caller.Principal is { } principal
            && RestrictedScopePolicy.Default.HeldBy(TokenAccessScope.GetScopeSet(principal.Claims)).Count > 0);
}
