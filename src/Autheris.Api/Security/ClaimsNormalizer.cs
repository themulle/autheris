namespace Autheris.Api.Security;

using System;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

/// <summary>
/// ADR-017 / K-K10: Canonical Normalizer for claims at the Gateway ingress edge.
/// Unifies Active Directory Windows-SIDs, OIDC/OAuth2 identity claims, and mTLS client certificates
/// into strongly-typed, canonical claims (ClaimTypes.PrimarySid, ClaimTypes.Role,
/// ClaimTypes.NameIdentifier). Group claims are not produced here: the identity pipeline resolves them
/// and is the only caller of <see cref="Normalize"/>.
/// </summary>
public static class ClaimsNormalizer
{
    public static ClaimsPrincipal Normalize(ClaimsPrincipal principal, X509Certificate2? clientCertificate = null)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var originalIdentity = principal.Identity as ClaimsIdentity;
        bool isAuthenticated = originalIdentity?.IsAuthenticated == true;

        // If unauthenticated, return unchanged - never forge an authenticated identity from an unvalidated raw TLS client cert
        if (!isAuthenticated)
        {
            return principal;
        }

        // Clone the principal and identity to avoid mutating shared/cached ClaimsPrincipal (M-1)
        var clonedPrincipal = principal.Clone();
        var identity = (ClaimsIdentity)clonedPrincipal.Identity!;

        if (clientCertificate != null)
        {
            var thumbprint = clientCertificate.Thumbprint ?? clientCertificate.GetCertHashString();
            var certName = clientCertificate.GetNameInfo(X509NameType.SimpleName, false) ?? clientCertificate.Subject;
            if (identity.FindFirst(ClaimTypes.NameIdentifier) == null)
            {
                identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, $"cert:{thumbprint}"));
            }
            if (identity.FindFirst(ClaimTypes.PrimarySid) == null)
            {
                identity.AddClaim(new Claim(ClaimTypes.PrimarySid, $"cert:{thumbprint}"));
            }
            if (identity.FindFirst(ClaimTypes.Name) == null)
            {
                identity.AddClaim(new Claim(ClaimTypes.Name, certName));
            }
            identity.AddClaim(new Claim("x509_thumbprint", thumbprint));
            identity.AddClaim(new Claim("client_cert_thumbprint", thumbprint));
            identity.AddClaim(new Claim("x509_subject", clientCertificate.Subject));
            identity.AddClaim(new Claim("x509_issuer", clientCertificate.Issuer));
        }

        // 1. Ensure ClaimTypes.PrimarySid & ClaimTypes.NameIdentifier are populated (Windows SID / AD / OIDC)
        var existingPrimarySid = identity.FindFirst(ClaimTypes.PrimarySid);
        if (existingPrimarySid == null)
        {
            var userSid = clonedPrincipal.GetUserSid();
            if (userSid != null)
            {
                identity.AddClaim(new Claim(ClaimTypes.PrimarySid, userSid.Value.Value, ClaimValueTypes.String, IdentityClaimIssuers.SynthesizedPrimarySid));
            }
        }

        if (identity.FindFirst(ClaimTypes.NameIdentifier) == null)
        {
            var explicitSub = identity.FindFirst("sub")?.Value;
            if (!string.IsNullOrWhiteSpace(explicitSub))
            {
                identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, explicitSub));
            }
            else
            {
                var fallbackSub = identity.FindFirst("oid")?.Value
                    ?? identity.FindFirst(ClaimTypes.PrimarySid)?.Value;
                if (!string.IsNullOrWhiteSpace(fallbackSub))
                {
                    identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, fallbackSub, ClaimValueTypes.String, IdentityClaimIssuers.FallbackNameIdentifier));
                }
            }
        }

        // 2. Ensure Client Certificate claims are populated if cert is present on connection
        if (clientCertificate != null)
        {
            var thumbprint = clientCertificate.Thumbprint ?? clientCertificate.GetCertHashString();
            if (identity.FindFirst("x509_thumbprint") == null)
            {
                identity.AddClaim(new Claim("x509_thumbprint", thumbprint));
            }
            if (identity.FindFirst("client_cert_thumbprint") == null)
            {
                identity.AddClaim(new Claim("client_cert_thumbprint", thumbprint));
            }
            if (identity.FindFirst("x509_subject") == null && !string.IsNullOrWhiteSpace(clientCertificate.Subject))
            {
                identity.AddClaim(new Claim("x509_subject", clientCertificate.Subject));
            }
        }

        // 3. Ensure ClaimTypes.Role is populated from any provider role claims and canonical GatewayRoles
        var existingRoles = identity.FindAll(ClaimTypes.Role)
            .Select(c => c.Value)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var allRoles = clonedPrincipal.GetUserRoles();
        foreach (var role in allRoles)
        {
            if (!existingRoles.Contains(role))
            {
                identity.AddClaim(new Claim(ClaimTypes.Role, role));
                existingRoles.Add(role);
            }

            // A prefixed role value (formerly tenant-scoped, "x:Role") grants nothing and is never canonicalized.
            if (role.Contains(':', StringComparison.Ordinal))
            {
                continue;
            }

            {
                // Global role
                if (GatewayRoleExtensions.TryParseRole(role, out var canonicalRole))
                {
                    var canonicalName = canonicalRole.ToString();
                    if (!existingRoles.Contains(canonicalName))
                    {
                        identity.AddClaim(new Claim(ClaimTypes.Role, canonicalName));
                        existingRoles.Add(canonicalName);
                    }

                    if (!identity.HasClaim(c => c.Type == "gateway_role" && string.Equals(c.Value, canonicalName, StringComparison.OrdinalIgnoreCase)))
                    {
                        identity.AddClaim(new Claim("gateway_role", canonicalName));
                    }
                }
            }
        }

        return clonedPrincipal;
    }
}
