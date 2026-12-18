namespace Autheris.Domain.Identity;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Security;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

public enum IdentityRealmKind
{
    EntraWorkforce = 1,
    EntraExternalId = 2,
    AzureAdB2C = 3,
    GenericOidc = 4,
    Adfs = 5,
    Kerberos = 6,
    ForwardAuth = 7,
    Basic = 8,
    Pat = 9,
    Customer = 10
}

public enum RealmGroupSource
{
    Resolver = 1, // Authoritative Role-Resolver pipeline; token groups dropped
    Token = 2,    // Inbound JWT 'groups' claim (legacy/explicit only)
    None = 3      // No groups recognized
}

public enum RealmProvisioningMode
{
    Scim = 1,     // Inbound push via SCIM 2.0
    Jit = 2,      // Just-in-time creation upon initial authenticated request
    None = 3      // Pre-seeded or external only
}

/// <summary>
/// Optional admission filter of a realm: when <see cref="ClaimName"/> is set, a principal is admitted only when it carries exactly one
/// distinct value of that claim and the value is listed in <see cref="AllowedValues"/> (ordinal). Well-known JWT short names and their
/// Microsoft/WS-Fed inbound-mapped claim URIs (for example <c>tid</c> and
/// <c>http://schemas.microsoft.com/identity/claims/tenantid</c>) are treated as equivalent while still enforcing a single distinct
/// value across both forms. A missing, conflicting or unlisted value is denied (fail closed, the value is never echoed).
/// </summary>
public sealed record RealmAdmission(string ClaimName, IReadOnlySet<string> AllowedValues)
{
    private static readonly FrozenDictionary<string, string> WellKnownClaimAliases = CreateWellKnownClaimAliases();

    public bool Admits(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var alias = WellKnownClaimAliases.GetValueOrDefault(ClaimName);
        string? raw = null;
        foreach (var claim in principal.Claims)
        {
            if (!string.Equals(claim.Type, ClaimName, StringComparison.Ordinal) &&
                (alias is null || !string.Equals(claim.Type, alias, StringComparison.Ordinal)))
            {
                continue;
            }

            var value = claim.Value ?? string.Empty;
            if (raw is null)
            {
                raw = value;
            }
            else if (!string.Equals(raw, value, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return raw is not null && AllowedValues.Contains(raw);
    }

    private static FrozenDictionary<string, string> CreateWellKnownClaimAliases()
    {
        (string ShortName, string MappedUri)[] pairs =
        [
            ("tid", "http://schemas.microsoft.com/identity/claims/tenantid"),
            ("oid", "http://schemas.microsoft.com/identity/claims/objectidentifier"),
            ("sub", ClaimTypes.NameIdentifier),
            ("upn", ClaimTypes.Upn),
            ("email", ClaimTypes.Email),
            ("unique_name", ClaimTypes.Name),
            ("given_name", ClaimTypes.GivenName),
            ("family_name", ClaimTypes.Surname),
            ("roles", ClaimTypes.Role),
            ("idp", "http://schemas.microsoft.com/identity/claims/identityprovider"),
        ];

        var aliases = new Dictionary<string, string>(pairs.Length * 2, StringComparer.Ordinal);
        foreach (var (shortName, mappedUri) in pairs)
        {
            aliases[shortName] = mappedUri;
            aliases[mappedUri] = shortName;
        }

        return aliases.ToFrozenDictionary(StringComparer.Ordinal);
    }
}

public enum ScimStaleSyncBehavior
{
    Degrade = 1,
    DropScimGroups = 2
}

public sealed record RealmScimSettings(
    bool AllowUpnCorrelation = false,
    bool RequireCorrelation = true,
    int MaxSyncAgeMinutes = 180,
    ScimStaleSyncBehavior StaleSyncBehavior = ScimStaleSyncBehavior.Degrade);

public sealed record IdentityRealm(
    string Id,
    IdentityRealmKind Kind,
    IReadOnlyList<string> Issuers,
    string? MetadataAddress,
    IReadOnlyList<string> Audiences,
    IReadOnlyList<string>? AllowedClientIds,
    string UserKeyClaim,
    string UpnClaim,
    RealmGroupSource GroupSource,
    IReadOnlyList<string> ResolverChain,
    RealmProvisioningMode Provisioning,
    IReadOnlySet<GatewayRole> AllowedGatewayRoles,
    bool Delegable = false
)
{
    public RealmScimSettings ScimSettings { get; init; } = new RealmScimSettings();

    /// <summary>Optional admission filter; null admits every principal the realm authenticates.</summary>
    public RealmAdmission? Admission { get; init; }

    /// <summary>Immutable subject-to-roles snapshot built from configuration at startup (ordinal subject keys); null or empty when the realm maps no workload subject.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<GatewayRole>>? SubjectRoles { get; init; }

    /// <summary>Whether the realm allows a subject mapping to grant the GatewayAdmin role.</summary>
    public bool AllowPrivilegedSubjectRoles { get; init; }

    public string RealmId => Id;

    public IdentityRealm(
        string id,
        IdentityRealmKind kind,
        RealmGroupSource groupSource = RealmGroupSource.Resolver,
        RealmProvisioningMode provisioning = RealmProvisioningMode.Scim,
        IReadOnlyList<string>? issuers = null,
        string? metadataAddress = null,
        IReadOnlyList<string>? audiences = null,
        IReadOnlyList<string>? allowedClientIds = null,
        string userKeyClaim = "oid",
        string upnClaim = "upn",
        IReadOnlyList<string>? resolverChain = null,
        IReadOnlySet<GatewayRole>? allowedGatewayRoles = null,
        bool delegable = false)
        : this(
            id,
            kind,
            issuers ?? [],
            metadataAddress,
            audiences ?? [],
            allowedClientIds,
            userKeyClaim,
            upnClaim,
            groupSource,
            resolverChain ?? ["scim-store"],
            provisioning,
            allowedGatewayRoles ?? new HashSet<GatewayRole>(),
            delegable)
    {
    }
}
