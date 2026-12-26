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

    /// <summary>
    /// Issue #1990: marker value (under <see cref="ClaimType"/>) of an agent identity whose blueprint explicitly opted out of the restriction.
    /// </summary>
    public const string AgentUnrestrictedValue = "agent_unrestricted";

    /// <summary>
    /// Issue #1990: gateway claim (issuer <see cref="Issuer"/>) naming one restricted scope (<c>Gateway:Governance:RestrictedScopes</c>) an
    /// admitted agent identity holds. It counts as a token scope for governance decisions only, never as a delegated permission.
    /// </summary>
    public const string RestrictedScopeClaimType = "autheris:restricted_scope";

    /// <summary>
    /// Issue #1990: scope-set marker of an agent identity whose restricted-scope claims are not on the principal (for example a principal
    /// rebuilt from a session). <see cref="IRestrictedScopePolicy.HeldBy"/> reads it as holding every configured restricted scope; it matches
    /// no consent rule scope.
    /// </summary>
    public const string AgentIdentityScope = "autheris:agent-identity";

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

    /// <summary>Issue #1990: true when the gateway marked the caller as an agent identity whose blueprint opted out of the restriction.</summary>
    public static bool IsAgentUnrestricted(IEnumerable<Claim>? claims) =>
        claims?.Any(c => c.Type == ClaimType && c.Value == AgentUnrestrictedValue && c.Issuer == Issuer) == true;

    /// <summary>Issue #1990: the restricted scopes the gateway granted to an admitted agent identity (gateway-issued claims only).</summary>
    public static IReadOnlyList<string> GetRestrictedScopeMarkers(IEnumerable<Claim>? claims) =>
        claims is null
            ? Array.Empty<string>()
            : claims.Where(c => c.Type == RestrictedScopeClaimType && c.Issuer == Issuer && !string.IsNullOrWhiteSpace(c.Value))
                .Select(c => c.Value)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

    /// <summary>
    /// Issue #1990: true when the claims describe an agent identity that counts as a restricted caller: an agent identity
    /// (<see cref="AgentIdentityClaims.IsAgentIdentity"/>) without the explicit opt-out marker.
    /// </summary>
    public static bool IsRestrictedAgentIdentity(IEnumerable<Claim>? claims)
    {
        return claims is not null && AgentIdentityClaims.IsAgentIdentity(claims) && !IsAgentUnrestricted(claims);
    }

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

    /// <summary>
    /// Whether the caller authenticated with a token that carries scopes, and <see cref="WriteScope"/> is not one of them. A scope claim that
    /// is empty or holds something else than scopes counts as well. Callers without a scope claim are not limited by it: sign-ins that know
    /// no scopes (Kerberos, ForwardAuth, Basic) and application identities, which are limited by their access mode.
    /// </summary>
    public static bool LacksWriteScope(this ClaimsPrincipal? principal) =>
        principal?.HasClaim(static c => IsScopeClaimType(c.Type)) == true && !principal.HasWriteScope();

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

    /// <summary>Issue #1990: marks an admitted agent identity whose blueprint explicitly opted out of the restriction.</summary>
    public static void MarkAgentUnrestricted(ClaimsIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (!identity.HasClaim(c => c.Type == ClaimType && c.Value == AgentUnrestrictedValue && c.Issuer == Issuer))
        {
            identity.AddClaim(new Claim(ClaimType, AgentUnrestrictedValue, ClaimValueTypes.String, Issuer));
        }
    }

    /// <summary>
    /// Issue #1990: gives an admitted agent identity the restricted scopes (bare names). The DML capability scope is never marked, so a
    /// marker can never grant a write.
    /// </summary>
    public static void MarkRestrictedScopes(ClaimsIdentity identity, IEnumerable<string> scopes)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(scopes);
        foreach (var scope in scopes)
        {
            if (string.IsNullOrWhiteSpace(scope))
            {
                continue;
            }

            var bare = ScopeNames.ToBareName(scope.Trim());
            if (bare.Length == 0 || IsWriteScope(bare) || bare.Contains(' ', StringComparison.Ordinal))
            {
                continue;
            }

            if (!identity.HasClaim(c => c.Type == RestrictedScopeClaimType && string.Equals(c.Value, bare, StringComparison.OrdinalIgnoreCase) && c.Issuer == Issuer))
            {
                identity.AddClaim(new Claim(RestrictedScopeClaimType, bare, ClaimValueTypes.String, Issuer));
            }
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
    /// Issue #1990: includes the restricted scopes the gateway marked on an admitted agent identity.
    public static IReadOnlyList<string> GetTokenScopes(ClaimsPrincipal? principal) =>
        principal == null
            ? Array.Empty<string>()
            : SplitScopeClaims(principal, OidcScopeClaimTypes)
                .Concat(GetRestrictedScopeMarkers(principal.Claims))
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

    private static readonly HashSet<string> EmptyScopeSet = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Issue #2000: returns the configured restricted scopes held by <paramref name="principal"/> (bare names, case-insensitive).
    /// An agent identity whose restricted-scope markers are absent (and without the explicit opt-out marker) holds every configured
    /// restricted scope (fail closed). Returns an empty set when <paramref name="principal"/> is null or
    /// <paramref name="restrictedScopes"/> is null or empty.
    /// </summary>
    public static IReadOnlySet<string> GetHeldRestrictedScopes(ClaimsPrincipal? principal, IEnumerable<string>? restrictedScopes)
    {
        if (principal is null || restrictedScopes is null)
        {
            return EmptyScopeSet;
        }

        var configured = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var scope in restrictedScopes)
        {
            if (string.IsNullOrWhiteSpace(scope))
            {
                continue;
            }

            var bare = ScopeNames.ToBareName(scope.Trim());
            if (bare.Length > 0)
            {
                configured.Add(bare);
            }
        }

        if (configured.Count == 0)
        {
            return EmptyScopeSet;
        }

        // Fail closed: an agent identity without restricted-scope markers and without opt-out holds every configured restricted scope.
        if (GetRestrictedScopeMarkers(principal.Claims).Count == 0 && IsRestrictedAgentIdentity(principal.Claims))
        {
            return configured;
        }

        HashSet<string>? held = null;
        foreach (var tokenScope in GetTokenScopes(principal))
        {
            var bare = ScopeNames.ToBareName(tokenScope.Trim());
            if (bare.Length > 0 && configured.TryGetValue(bare, out var match))
            {
                (held ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase)).Add(match);
            }
        }

        return held ?? EmptyScopeSet;
    }

    /// <summary>
    /// The scope set of governance decisions: the delegated scopes and, issue #1990, the restricted scopes of an admitted agent identity
    /// (or <see cref="AgentIdentityScope"/> when the agent identity's restricted-scope claims are missing).
    /// </summary>
    public static IReadOnlySet<string> GetScopeSet(ClaimsPrincipal? principal)
    {
        if (principal == null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var set = WithoutWriteScope(new HashSet<string>(GetScopes(principal), StringComparer.OrdinalIgnoreCase));
        AddAgentIdentityScopes(set, principal.Claims);
        return set;
    }

    /// <inheritdoc cref="GetScopeSet(ClaimsPrincipal?)"/>
    public static IReadOnlySet<string> GetScopeSet(IEnumerable<Claim>? claims)
    {
        if (claims == null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var set = WithoutWriteScope(GetDelegatedScopes(claims));
        AddAgentIdentityScopes(set, claims);
        return set;
    }

    /// <summary>
    /// The scopes the token itself carries (<c>scp</c>, its URI form and <c>scope</c>), without the gateway's agent-identity scopes. Used where a
    /// scope is a delegated permission rather than a governance input.
    /// </summary>
    public static IReadOnlySet<string> GetDelegatedScopeSet(IEnumerable<Claim>? claims)
    {
        if (claims == null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return WithoutWriteScope(GetDelegatedScopes(claims));
    }

    private static void AddAgentIdentityScopes(HashSet<string> set, IEnumerable<Claim> claims)
    {
        var marked = false;
        foreach (var claim in claims)
        {
            if (claim.Type == RestrictedScopeClaimType && claim.Issuer == Issuer && !string.IsNullOrWhiteSpace(claim.Value))
            {
                set.Add(claim.Value);
                marked = true;
            }
        }

        // Fail closed: an agent identity without the opt-out marker is restricted even when its restricted-scope claims were lost.
        if (!marked && IsRestrictedAgentIdentity(claims))
        {
            set.Add(AgentIdentityScope);
        }
    }

    private static HashSet<string> GetDelegatedScopes(IEnumerable<Claim> claims)
    {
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
        return set;
    }

    // Fail closed: filtering must never turn a delegated (non-empty) set into an empty, "unrestricted" one.
    private static HashSet<string> WithoutWriteScope(HashSet<string> set)
    {
        var filtered = new HashSet<string>(set.Where(s => !IsWriteScope(s)), StringComparer.OrdinalIgnoreCase);
        return filtered.Count == 0 ? set : filtered;
    }
}
