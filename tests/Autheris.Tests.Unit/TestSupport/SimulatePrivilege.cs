namespace Autheris.Tests.Unit.TestSupport;

using System.Linq;
using System.Security.Claims;
using Autheris.Application.Security;
using Autheris.Domain.Governance;

/// <summary>Gives a test caller the approved functional right that permits query analysis simulation.</summary>
internal static class SimulatePrivilege
{
    public static Claim Claim() => new(FunctionalRightClaims.ClaimType, FunctionalRight.GovernanceSimulate.Value);

    public static ClaimsPrincipal Grant(ClaimsPrincipal principal)
    {
        (principal.Identities.FirstOrDefault() ?? new ClaimsIdentity()).AddClaim(Claim());
        return principal;
    }
}
