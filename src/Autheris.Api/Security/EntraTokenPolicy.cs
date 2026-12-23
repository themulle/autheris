namespace Autheris.Api.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

/// <summary>
/// Finding 3.3 / R13: applies scope and token-kind rules to a validated Entra token.
/// App-only tokens follow <see cref="EntraIdAuthOptions.AppOnlyTokens"/>; user tokens limited to
/// <see cref="EntraIdAuthOptions.ReadOnlyScopes"/> become read-only. Issue #1990: an autonomous Entra Agent ID agent identity of a listed
/// blueprint (<see cref="EntraIdAuthOptions.AgentBlueprints"/>) is admitted by its blueprint with the blueprint's access mode and restriction.
/// </summary>
public static class EntraTokenPolicy
{
    /// <returns>A failure reason when the token must be rejected, otherwise <c>null</c>.</returns>
    public static string? Apply(
        ClaimsPrincipal principal,
        EntraIdAuthOptions options,
        IIdentitySubjectResolver subjectResolver,
        IRestrictedScopePolicy? restrictedScopes = null)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (principal.Identity is not ClaimsIdentity identity)
        {
            return null;
        }

        // SG-08: Check for scopes (scp) and roles (roles).
        // The unscoped "/" value of an app-only token carries no permission: it is dropped before any rule runs, so the token is judged app-only.
        var scopes = TokenAccessScope.GetScopes(principal);
        if (scopes.Count > 0 && scopes.All(s => string.Equals(s, UnscopedValue, StringComparison.Ordinal)))
        {
            RemoveScopeClaims(principal);
            scopes = [];
        }

        var roles = principal.FindAll(options.RolesClaimType ?? "roles")
            .Concat(principal.FindAll(ClaimTypes.Role))
            .Select(c => c.Value)
            .ToList();

        // 1. Reject ID tokens explicitly: if token has 'nonce' claim typical of ID tokens.
        if (principal.HasClaim(c => c.Type == "nonce"))
        {
            return "ID tokens are not accepted as access tokens.";
        }

        // 2. Access-token shape: reject unless azp (v2) or appid (v1) is present and non-empty.
        // Entra ID tokens never carry either.
        var azp = principal.FindFirst("azp")?.Value;
        var appid = principal.FindFirst("appid")?.Value;
        if (string.IsNullOrWhiteSpace(azp) && string.IsNullOrWhiteSpace(appid))
        {
            return "Token is not an Entra access token (missing 'azp'/'appid').";
        }

        // 3. Optional idtyp claim: if present, must be 'app' or 'user'.
        var idtyp = principal.FindFirst("idtyp")?.Value;
        if (idtyp != null && !string.Equals(idtyp, "app", StringComparison.OrdinalIgnoreCase) && !string.Equals(idtyp, "user", StringComparison.OrdinalIgnoreCase))
        {
            return "Token has an invalid 'idtyp' claim.";
        }

        // 4. Tokens without scp and without roles cannot access the API.
        if (scopes.Count == 0 && roles.Count == 0)
        {
            return "Token without scopes ('scp') or roles ('roles') is not accepted as an API access token.";
        }

        // Issue #1990: an agent identity of a listed blueprint is admitted by the blueprint path; any token that does not meet every
        // condition of that path is handled by the rules below, unchanged.
        if (options.AgentBlueprints is { Count: > 0 } && MatchAgentBlueprint(principal, options, roles, subjectResolver) is { } blueprint)
        {
            AdmitAgentIdentity(principal, identity, blueprint, restrictedScopes ?? RestrictedScopePolicy.Default);
            return null;
        }

        var isAppOnly = scopes.Count == 0 && subjectResolver.ResolveSubject(principal).Type == SubjectType.ServicePrincipal;

        // Client allowlist check (GHSA-hw85-rqjh-cwxx)
        if (options.AllowedClientIds.Count > 0)
        {
            var clientId = azp
                ?? appid
                ?? principal.FindFirst("client_id")?.Value;

            if (string.IsNullOrWhiteSpace(clientId) ||
                !options.AllowedClientIds.Contains(clientId, StringComparer.OrdinalIgnoreCase))
            {
                var target = isAppOnly ? "allowed app-only clients" : "allowed clients";
                return $"Client application '{clientId}' is not in the list of {target}.";
            }
        }

        // Delegated Entra tokens always carry scp; only tokens without it can be app-only.
        if (isAppOnly)
        {
            // App-only tokens must have at least one application role assigned
            if (roles.Count == 0)
            {
                return "App-only tokens require an assigned application role ('roles').";
            }

            var appClientId = azp ?? appid ?? principal.FindFirst("client_id")?.Value;
            switch (options.AppOnlyTokens)
            {
                case AppOnlyTokenAccess.Deny:
                    if (!string.IsNullOrWhiteSpace(appClientId) &&
                        options.AppOnlyClientIds.Contains(appClientId, StringComparer.OrdinalIgnoreCase))
                    {
                        TokenAccessScope.MarkConsentOnly(identity);
                        TokenAccessScope.MarkReadOnly(identity);
                        break;
                    }

                    return "App-only tokens are not accepted.";
                case AppOnlyTokenAccess.ReadOnly:
                    TokenAccessScope.MarkReadOnly(identity);
                    break;
            }

            return null;
        }

        if (scopes.Count == 0)
        {
            return "Delegated tokens require 'scp'.";
        }

        var readOnlyScopes = options.GetEffectiveReadOnlyScopes();
        var selfServiceScopes = options.GetEffectiveReadOnlySelfServiceScopes();
        var permittedReadOnlyScopes = readOnlyScopes.Concat(selfServiceScopes).ToList();

        if (scopes.Count > 0 && options.GetEffectiveAccessReviewScopes() is { Count: > 0 } consentOnlyScopes &&
            scopes.Any(s => consentOnlyScopes.Any(c => TokenAccessScope.IsSameScope(c, s))))
        {
            TokenAccessScope.MarkConsentOnly(identity);
        }
        else if (scopes.Count > 0 && permittedReadOnlyScopes.Count > 0 &&
                 scopes.All(s => permittedReadOnlyScopes.Any(r => TokenAccessScope.IsSameScope(r, s))))
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        return null;
    }

    /// <summary>
    /// Issue #1990: the configured blueprint that admits this token, or null. Every condition must hold: <c>idtyp</c> is <c>app</c> (and nothing
    /// else), <c>xms_act_fct</c> is well-formed and lists <c>11</c>, <c>xms_sub_fct</c> is absent or well-formed without <c>13</c>,
    /// <c>xms_par_app_azp</c> is one GUID of exactly one configured blueprint, the client id (<c>azp</c>/<c>appid</c>) is one GUID other than the
    /// blueprint, the issuer and <c>tid</c> belong to the configured tenant, the token carries an application role, it carries no delegated
    /// scope other than the unscoped value <c>/</c>, and the subject is a service principal.
    /// </summary>
    internal static EntraAgentBlueprintConfig? MatchAgentBlueprint(
        ClaimsPrincipal principal,
        EntraIdAuthOptions options,
        IReadOnlyCollection<string> roles,
        IIdentitySubjectResolver subjectResolver)
    {
        if (roles.Count == 0 || !AllValuesEqual(principal, "idtyp", "app"))
        {
            return null;
        }

        if (AgentIdentityClaims.ReadFacets(principal, AgentIdentityClaims.ActorFactsClaimType, out var actorFacets) != AgentIdentityClaims.FacetState.Present
            || !actorFacets.Contains(11))
        {
            return null;
        }

        var subjectFacetState = AgentIdentityClaims.ReadFacets(principal, AgentIdentityClaims.SubjectFactsClaimType, out var subjectFacets);
        if (subjectFacetState == AgentIdentityClaims.FacetState.Malformed || subjectFacets.Contains(13))
        {
            return null;
        }

        if (AgentIdentityClaims.ReadBlueprintAppId(principal.Claims) is not { } blueprintId || !Guid.TryParseExact(blueprintId, "D", out var blueprintGuid))
        {
            return null;
        }

        EntraAgentBlueprintConfig? match = null;
        foreach (var entry in options.AgentBlueprints)
        {
            if (entry is not null && Guid.TryParseExact(entry.BlueprintAppId?.Trim(), "D", out var configured) && configured == blueprintGuid)
            {
                if (match is not null)
                {
                    return null;
                }

                match = entry;
            }
        }

        if (match is null)
        {
            return null;
        }

        if (SingleGuid(principal, "azp", "appid") is not { } clientGuid || clientGuid == blueprintGuid)
        {
            return null;
        }

        if (!Guid.TryParseExact(options.TenantId?.Trim(), "D", out var tenant)
            || SingleGuid(principal, "tid", "http://schemas.microsoft.com/identity/claims/tenantid") != tenant)
        {
            return null;
        }

        var issuers = principal.FindAll("iss").Select(c => c.Value).ToList();
        var entraIssuers = TokenPolicySelector.EntraIssuers(options);
        if (issuers.Count == 0 || !issuers.All(entraIssuers.Contains))
        {
            return null;
        }

        if (CarriesAnyScopeButUnscoped(principal))
        {
            return null;
        }

        return subjectResolver.ResolveSubject(principal).Type == SubjectType.ServicePrincipal ? match : null;
    }

    /// <summary>
    /// True when the token carries any scope other than the unscoped <c>"/"</c>: a value of <c>scp</c>, its WS-Federation URI form or RFC 9068
    /// <c>scope</c>, or a restricted-scope marker of the gateway. Reads the raw claims rather than <see cref="TokenAccessScope.GetTokenScopes"/>
    /// so <see cref="RealmTokenScopePolicy"/> stays its scope-policy caller (enforced by architecture test).
    /// </summary>
    private static bool CarriesAnyScopeButUnscoped(ClaimsPrincipal principal)
    {
        foreach (var claim in principal.Claims)
        {
            if (!TokenAccessScope.IsScopeClaimType(claim.Type))
            {
                continue;
            }

            foreach (var scope in claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (!string.Equals(scope, UnscopedValue, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return TokenAccessScope.GetRestrictedScopeMarkers(principal.Claims).Any(s => !string.Equals(s, UnscopedValue, StringComparison.Ordinal));
    }

    /// <summary>The value Entra puts in <c>scp</c> of an unscoped app-only agent token.</summary>
    private const string UnscopedValue = "/";

    private static void RemoveScopeClaims(ClaimsPrincipal principal)
    {
        foreach (var source in principal.Identities)
        {
            foreach (var claim in source.Claims.Where(c => TokenAccessScope.IsScopeClaimType(c.Type)).ToList())
            {
                source.TryRemoveClaim(claim);
            }
        }
    }

    private static void AdmitAgentIdentity(ClaimsPrincipal principal, ClaimsIdentity identity, EntraAgentBlueprintConfig blueprint, IRestrictedScopePolicy restrictedScopes)
    {
        RemoveScopeClaims(principal);

        if (blueprint.AccessMode != AgentBlueprintAccess.ReadWrite)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        if (blueprint.Restricted)
        {
            TokenAccessScope.MarkRestrictedScopes(identity, restrictedScopes.Scopes);
        }
        else
        {
            TokenAccessScope.MarkAgentUnrestricted(identity);
        }
    }

    private static bool AllValuesEqual(ClaimsPrincipal principal, string claimType, string expected)
    {
        var any = false;
        foreach (var claim in principal.FindAll(claimType))
        {
            if (!string.Equals(claim.Value?.Trim(), expected, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            any = true;
        }

        return any;
    }

    /// <summary>The GUID when every claim of the given types carries the same GUID (at least one claim); otherwise null.</summary>
    private static Guid? SingleGuid(ClaimsPrincipal principal, params string[] claimTypes)
    {
        Guid? found = null;
        foreach (var type in claimTypes)
        {
            foreach (var claim in principal.FindAll(type))
            {
                if (!Guid.TryParseExact(claim.Value?.Trim(), "D", out var value) || value == Guid.Empty || (found is { } prior && prior != value))
                {
                    return null;
                }

                found = value;
            }
        }

        return found;
    }
}
