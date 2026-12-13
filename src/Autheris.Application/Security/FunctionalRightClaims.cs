namespace Autheris.Application.Security;

using System;
using System.Security.Claims;
using Autheris.Domain.Governance;

/// <summary>
/// Reads the functional rights of a principal. The identity pipeline strips inbound claims of this type and issues them only from
/// approved functional-right mappings, so a token or proxy header can never carry a right by itself.
/// </summary>
public static class FunctionalRightClaims
{
    /// <summary>Claim type of a functional right issued by the identity pipeline.</summary>
    public const string ClaimType = "autheris:functional_right";

    public static bool HasRight(ClaimsPrincipal? principal, FunctionalRight right)
    {
        if (principal?.Identity?.IsAuthenticated != true || string.IsNullOrWhiteSpace(right.Value))
        {
            return false;
        }

        foreach (var claim in principal.Claims)
        {
            if (string.Equals(claim.Type, ClaimType, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(claim.Value, right.Value, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
