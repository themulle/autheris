namespace Autheris.Application.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Application.Catalog.External;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;

/// <summary>
/// The one place where policy-relevant identity facts are read from raw token claims (<c>tid</c>, <c>iss</c>, <c>aud</c>, <c>azp</c>,
/// <c>appid</c>, <c>acct</c>, <c>idp</c>, <c>idtyp</c>, <c>gty</c>, scopes). Policy code outside the security layer reads the resulting
/// <see cref="IdentityFacts"/> only. Pipeline-issued markers (realm kind, subject kind) take precedence over token claims.
/// </summary>
public static class IdentityFactsReader
{
    private const string TenantIdUri = "http://schemas.microsoft.com/identity/claims/tenantid";
    private const string IdentityProviderUri = "http://schemas.microsoft.com/identity/claims/identityprovider";

    private static readonly string[] EntraHosts =
    [
        "login.microsoftonline.com",
        "sts.windows.net",
        "login.microsoftonline.us",
        "login.partner.microsoftonline.cn"
    ];

    /// <summary>Reads the facts of <paramref name="subject"/> from the union of its claims and its principal's claims.</summary>
    public static IdentityFacts Read(SecurityPrincipalContext subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        var claims = CollectClaims(subject);
        return Read(claims, subject.Principal);
    }

    /// <summary>Reads the facts from <paramref name="claims"/>; <paramref name="principal"/> feeds the app-only predicate when present.</summary>
    public static IdentityFacts Read(IReadOnlyList<Claim> claims, ClaimsPrincipal? principal = null)
    {
        ArgumentNullException.ThrowIfNull(claims);
        var issuer = FindSingleClaimValue(claims, "iss");
        var (clientId, conflicting) = ReadClientId(claims);
        return new IdentityFacts
        {
            RealmId = FindFirstClaimValue(claims, "autheris:realm"),
            PipelineRealmKind = ReadPipelineRealmKind(claims),
            Issuer = issuer,
            TenantBoundEntraTenantId = ReadTenantBinding(claims, issuer),
            Audiences = claims
                .Where(c => string.Equals(c.Type, "aud", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(c.Value))
                .Select(c => c.Value.Trim())
                .ToList(),
            IsGuest = HasExplicitGuestIndicator(claims),
            SubjectKind = IsServicePrincipal(claims, principal) ? IdentitySubjectKind.ServicePrincipal : IdentitySubjectKind.User,
            ClientId = clientId,
            HasConflictingClientIds = conflicting,
            AccountType = FindSingleClaimValue(claims, "acct"),
            Scopes = TokenAccessScope.GetScopeSet(claims)
        };
    }

    private static List<Claim> CollectClaims(SecurityPrincipalContext subject)
    {
        if (subject.Claims is null && subject.Principal is null)
        {
            return [];
        }

        if (subject.Claims is null)
        {
            return [.. subject.Principal!.Claims];
        }

        if (subject.Principal is null)
        {
            return [.. subject.Claims];
        }

        var seen = new HashSet<(string Type, string Value, string Issuer)>();
        var merged = new List<Claim>();
        foreach (var c in subject.Claims.Concat(subject.Principal.Claims))
        {
            if (seen.Add((c.Type, c.Value, c.Issuer)))
            {
                merged.Add(c);
            }
        }

        return merged;
    }

    private static IdentityRealmKind? ReadPipelineRealmKind(IReadOnlyList<Claim> claims)
    {
        foreach (var claim in claims)
        {
            if (string.Equals(claim.Type, "autheris:realm_kind", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(claim.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal) &&
                Enum.TryParse<IdentityRealmKind>(claim.Value, ignoreCase: true, out var kind))
            {
                return kind;
            }
        }

        return null;
    }

    private static Guid? ReadTenantBinding(IReadOnlyList<Claim> claims, string? issuer)
    {
        if (!TryReadSingleGuidClaim(claims, ["tid", TenantIdUri], out var tokenTid))
        {
            return null;
        }

        return !string.IsNullOrWhiteSpace(issuer) && TryExtractEntraTenantGuid(issuer, out var issuerTid) && issuerTid == tokenTid
            ? tokenTid
            : null;
    }

    private static bool HasExplicitGuestIndicator(IReadOnlyList<Claim> claims)
    {
        foreach (var claim in claims)
        {
            if (string.Equals(claim.Type, "acct", StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(claim.Value?.Trim(), "1", StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (IsUpnClaimType(claim.Type) &&
                     claim.Value?.Contains("#EXT#", StringComparison.OrdinalIgnoreCase) == true)
            {
                return true;
            }
        }

        var idp = FindFirstClaimValue(claims, "idp") ?? FindFirstClaimValue(claims, IdentityProviderUri);
        if (string.IsNullOrWhiteSpace(idp))
        {
            return false;
        }

        var iss = FindFirstClaimValue(claims, "iss");
        if (string.IsNullOrWhiteSpace(iss))
        {
            return true;
        }

        if (!TryExtractEntraTenantGuid(iss, out var issuerTid))
        {
            return !string.Equals(TrimTrailingSlash(idp), TrimTrailingSlash(iss), StringComparison.OrdinalIgnoreCase);
        }

        if (Guid.TryParse(idp.Trim(), out var idpGuid))
        {
            return idpGuid != issuerTid;
        }

        if (TryExtractEntraTenantGuid(idp, out var idpUrlTid))
        {
            return idpUrlTid != issuerTid;
        }

        return !string.Equals(TrimTrailingSlash(idp), TrimTrailingSlash(iss), StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsServicePrincipal(IReadOnlyList<Claim> claims, ClaimsPrincipal? principal)
    {
        if (claims.Any(c =>
            string.Equals(c.Type, McpProtocolHandler.IdentityKindClaimType, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(c.Value, McpProtocolHandler.ApplicationIdentityKind, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (claims.Any(c =>
            string.Equals(c.Type, "autheris:subject_kind", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(c.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal) &&
            string.Equals(c.Value, "sp", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (string.Equals(FindFirstClaimValue(claims, "idtyp"), "app", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var gty = FindFirstClaimValue(claims, "gty");
        if (string.Equals(gty, "client-credentials", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(gty, "client_credentials", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (principal is not null && AppOnlyPrincipal.Is(principal))
        {
            return true;
        }

        var hasClientId = claims.Any(c =>
            (string.Equals(c.Type, "azp", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(c.Type, "appid", StringComparison.OrdinalIgnoreCase)) &&
            !string.IsNullOrWhiteSpace(c.Value));
        return hasClientId &&
               TokenAccessScope.GetScopeSet(claims).Count == 0 &&
               !claims.Any(c => IsUpnClaimType(c.Type) ||
                                string.Equals(c.Type, "acct", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(c.Type, "email", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(c.Type, ClaimTypes.Email, StringComparison.OrdinalIgnoreCase));
    }

    private static (string? ClientId, bool Conflicting) ReadClientId(IReadOnlyList<Claim> claims)
    {
        string? clientId = null;
        foreach (var candidate in new[] { FindSingleClaimValue(claims, "azp"), FindSingleClaimValue(claims, "appid"), FindSingleClaimValue(claims, "client_id") })
        {
            if (candidate is null)
            {
                continue;
            }

            if (clientId is null)
            {
                clientId = candidate;
            }
            else if (!string.Equals(clientId, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return (null, true);
            }
        }

        return (string.IsNullOrWhiteSpace(clientId) ? null : clientId, false);
    }

    private static bool TryReadSingleGuidClaim(IReadOnlyList<Claim> claims, IReadOnlyList<string> claimTypes, out Guid parsed)
    {
        parsed = default;
        string? raw = null;
        foreach (var claim in claims)
        {
            if (!claimTypes.Any(t => string.Equals(claim.Type, t, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var value = claim.Value?.Trim();
            if (string.IsNullOrWhiteSpace(value))
            {
                return false;
            }

            if (raw is null)
            {
                raw = value;
            }
            else if (!string.Equals(raw, value, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return raw is not null && Guid.TryParse(raw, out parsed) && parsed != Guid.Empty;
    }

    private static bool TryExtractEntraTenantGuid(string rawUrl, out Guid tenantGuid)
    {
        tenantGuid = default;
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!EntraHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        var firstSegment = uri.AbsolutePath.Trim('/').Split('/', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return !string.IsNullOrWhiteSpace(firstSegment) &&
               Guid.TryParse(firstSegment, out tenantGuid) &&
               tenantGuid != Guid.Empty;
    }

    private static bool IsUpnClaimType(string type) =>
        string.Equals(type, "upn", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, ClaimTypes.Upn, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "preferred_username", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "unique_name", StringComparison.OrdinalIgnoreCase);

    private static string? FindFirstClaimValue(IReadOnlyList<Claim> claims, string type)
    {
        foreach (var c in claims)
        {
            if (string.Equals(c.Type, type, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(c.Value))
            {
                return c.Value.Trim();
            }
        }

        return null;
    }

    private static string? FindSingleClaimValue(IReadOnlyList<Claim> claims, string type)
    {
        string? value = null;
        foreach (var c in claims)
        {
            if (!string.Equals(c.Type, type, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var current = c.Value?.Trim();
            if (string.IsNullOrWhiteSpace(current))
            {
                return null;
            }

            if (value is null)
            {
                value = current;
            }
            else if (!string.Equals(value, current, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
        }

        return value;
    }

    private static string TrimTrailingSlash(string value) => value.Trim().TrimEnd('/');
}
