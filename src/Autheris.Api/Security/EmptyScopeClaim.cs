namespace Autheris.Api.Security;

using System.Security.Claims;
using Autheris.Domain.Security;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

/// <summary>
/// The token handler makes one claim per entry of a JSON array, so an empty array leaves no claim and the token would look like one of a
/// sign-in without scopes. A scope member that left no claim is kept as an empty claim: the token carries scopes, and has none.
/// </summary>
internal static class EmptyScopeClaim
{
    private static readonly string[] Members = ["scp", "scope"];

    public static void Keep(ClaimsPrincipal? principal, SecurityToken? token)
    {
        if (principal?.Identity is not ClaimsIdentity identity || token is not JsonWebToken jwt
            || principal.HasClaim(static c => TokenAccessScope.IsScopeClaimType(c.Type)))
        {
            return;
        }

        foreach (var member in Members)
        {
            if (jwt.TryGetPayloadValue<object>(member, out _))
            {
                identity.AddClaim(new Claim(member, string.Empty));
            }
        }
    }
}
