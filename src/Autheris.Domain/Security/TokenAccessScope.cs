namespace Autheris.Domain.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;

/// <summary>
/// Finding 3.3 / R13: marks principals whose token only permits reading (delegated agent scope or app-only token).
/// The marker carries a fixed issuer that no token can supply, so it cannot be forged through an inbound claim.
/// </summary>
public static class TokenAccessScope
{
    public const string ClaimType = "autheris:access_mode";
    public const string ReadOnlyValue = "read";
    public const string ConsentOnlyValue = "consent_only";
    public const string Issuer = "Autheris:TokenAccessScope";

    /// <summary>Capability scope a token must carry for DML (read from validated claims only); it is not a data scope.</summary>
    public const string WriteScope = "Sql.Write";

    /// <summary>The claim type of delegated scopes in an Entra access token.</summary>
    public const string DelegatedScopeClaimType = "scp";

    private static readonly string[] ScopeClaimTypes =
    [
        "scp",
        "http://schemas.microsoft.com/identity/claims/scope"
    ];

    private static readonly string[] OidcScopeClaimTypes =
    [
        "scp",
        "http://schemas.microsoft.com/identity/claims/scope",
        "scope"
    ];

    /// <summary>True for the claim types that carry delegated scopes: <c>scp</c>, its JwtBearer-mapped URI and RFC 9068 <c>scope</c>.</summary>
    public static bool IsScopeClaimType(string? type) =>
        type is not null && OidcScopeClaimTypes.Contains(type, StringComparer.OrdinalIgnoreCase);

    /// <summary>True for the delegated-scope claim types of an Entra token (<c>scp</c> and its WS-Federation URI form), case-insensitive.</summary>
    public static bool IsDelegatedScopeClaimType(string? type) =>
        type is not null && ScopeClaimTypes.Contains(type, StringComparer.OrdinalIgnoreCase);

    /// <summary>True for the two JWT scope claim names <c>scp</c> and <c>scope</c> (case-insensitive), without the WS-Federation URI form.</summary>
    public static bool IsJwtScopeClaimType(string? type) =>
        string.Equals(type, "scp", StringComparison.OrdinalIgnoreCase) || string.Equals(type, "scope", StringComparison.OrdinalIgnoreCase);

    public static bool IsReadOnly(this ClaimsPrincipal? principal) =>
        principal?.HasClaim(c => c.Type == ClaimType && c.Value == ReadOnlyValue && c.Issuer == Issuer) == true;

    public static bool IsConsentOnly(this ClaimsPrincipal? principal) =>
        principal?.HasClaim(c => c.Type == ClaimType && c.Value == ConsentOnlyValue && c.Issuer == Issuer) == true;

    /// <summary>
    /// Checks whether the principal carries the specified delegated scope (comparing bare names).
    /// </summary>
    public static bool HasScope(this ClaimsPrincipal? principal, string scope)
    {
        if (principal == null || string.IsNullOrWhiteSpace(scope)) return false;
        var bareTarget = ScopeNames.ToBareName(scope.Trim());
        return GetScopes(principal).Any(s => string.Equals(ScopeNames.ToBareName(s), bareTarget, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Whether the token carries the DML capability scope <see cref="WriteScope"/>. Unlike <see cref="HasScope"/> it also reads the
    /// RFC 9068 <c>scope</c> claim, because realm and ADFS issuers deliver delegated scopes there (the read-only classification of those
    /// tokens already reads it). A read-only marking still wins; callers check <see cref="IsReadOnly"/> first.
    /// </summary>
    public static bool HasWriteScope(this ClaimsPrincipal? principal) =>
        principal != null && SplitScopeClaims(principal, OidcScopeClaimTypes).Any(IsWriteScope);

    private static bool IsWriteScope(string scope) =>
        string.Equals(ScopeNames.ToBareName(scope), WriteScope, StringComparison.OrdinalIgnoreCase);

    public static void MarkReadOnly(ClaimsIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!identity.HasClaim(c => c.Type == ClaimType && c.Value == ReadOnlyValue && c.Issuer == Issuer))
        {
            identity.AddClaim(new Claim(ClaimType, ReadOnlyValue, ClaimValueTypes.String, Issuer));
        }
    }

    public static void MarkConsentOnly(ClaimsIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!identity.HasClaim(c => c.Type == ClaimType && c.Value == ConsentOnlyValue && c.Issuer == Issuer))
        {
            identity.AddClaim(new Claim(ClaimType, ConsentOnlyValue, ClaimValueTypes.String, Issuer));
        }
    }

    /// <summary>Delegated scopes of the token (space-separated <c>scp</c>, raw or mapped by JwtBearer).</summary>
    public static IReadOnlyList<string> GetScopes(ClaimsPrincipal? principal) =>
        principal == null
            ? Array.Empty<string>()
            : SplitScopeClaims(principal, ScopeClaimTypes).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>
    /// Token scopes across <c>scp</c>, its JwtBearer-mapped URI, and RFC 9068 <c>scope</c> (space-separated,
    /// deduplicated by bare name case-insensitively). Retains all scopes including <see cref="WriteScope"/>.
    /// </summary>
    public static IReadOnlyList<string> GetTokenScopes(ClaimsPrincipal? principal) =>
        principal == null
            ? Array.Empty<string>()
            : SplitScopeClaims(principal, OidcScopeClaimTypes)
                .DistinctBy(ScopeNames.ToBareName, StringComparer.OrdinalIgnoreCase)
                .ToList();

    private static IEnumerable<string> SplitScopeClaims(ClaimsPrincipal principal, string[] claimTypes) =>
        claimTypes
            .SelectMany(principal.FindAll)
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    /// <summary>
    /// Compares a configured scope (which may use the full form <c>api://app/Agent.Read</c>) against a token scope
    /// by bare name (case-insensitive).
    /// </summary>
    public static bool IsSameScope(string configured, string tokenScope)
    {
        if (string.IsNullOrWhiteSpace(configured) || string.IsNullOrWhiteSpace(tokenScope))
        {
            return false;
        }

        var configuredBare = ScopeNames.ToBareName(configured.Trim());
        var tokenBare = ScopeNames.ToBareName(tokenScope.Trim());
        return configuredBare.Length > 0
            && string.Equals(configuredBare, tokenBare, StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlySet<string> GetScopeSet(ClaimsPrincipal? principal)
    {
        if (principal == null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return WithoutWriteScope(new HashSet<string>(GetScopes(principal), StringComparer.OrdinalIgnoreCase));
    }

    public static IReadOnlySet<string> GetScopeSet(IEnumerable<Claim>? claims)
    {
        if (claims == null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var claim in claims)
        {
            if (ScopeClaimTypes.Contains(claim.Type, StringComparer.OrdinalIgnoreCase) ||
                string.Equals(claim.Type, "scope", StringComparison.OrdinalIgnoreCase))
            {
                var parts = claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                foreach (var part in parts)
                {
                    set.Add(part);
                }
            }
        }
        return WithoutWriteScope(set);
    }

    // Fail closed: filtering must never turn a delegated (non-empty) set into an empty, "unrestricted" one.
    private static HashSet<string> WithoutWriteScope(HashSet<string> set)
    {
        var filtered = new HashSet<string>(set.Where(s => !IsWriteScope(s)), StringComparer.OrdinalIgnoreCase);
        return filtered.Count == 0 ? set : filtered;
    }
}
