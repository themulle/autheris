namespace Autheris.Application.Sql.View;

using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Security;

/// <summary>
/// Issue #1295: per-scope restriction disabling structured WebSQL <c>view</c> composition for token scopes configured under
/// <c>Gateway:GraphQL:TableRootsOnlyScopes</c> (the fixed-query scope restriction model of #1198). Checked before the view
/// is parsed or composed; refusal is HTTP 403 with <see cref="WebSqlViewException.ViewNotAllowedCode"/>.
/// </summary>
public static class WebSqlViewScopePolicy
{
    public const string RefusalMessage =
        "Structured WebSQL views are not allowed for this token scope; send a fixed SQL statement without 'view'.";

    /// <summary>True when the caller holds any scope listed in <paramref name="restrictedScopes"/> (bare name, case-insensitive).</summary>
    public static bool IsViewDisabled(ClaimsPrincipal? principal, IReadOnlyList<string>? restrictedScopes)
    {
        if (principal is null || restrictedScopes is null || restrictedScopes.Count == 0)
        {
            return false;
        }

        foreach (var tokenScope in TokenAccessScope.GetTokenScopes(principal))
        {
            foreach (var configured in restrictedScopes)
            {
                if (TokenAccessScope.IsSameScope(configured, tokenScope))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
