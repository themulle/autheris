namespace Autheris.Api.Security;

using System;
using System.Collections.Generic;
using Autheris.Domain.Identity;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;

/// <summary>
/// Maps the exact issuers of the configured GenericOidc realms to their JwtBearer scheme names. Built once at startup from configuration;
/// an issuer that is not listed has no scheme here and is rejected by the Entra / AD FS schemes' issuer validation.
/// </summary>
public sealed class GenericOidcSchemeMap
{
    public const string SchemePrefix = "Bearer:realm:";

    private readonly Autheris.Domain.Options.AuthenticationOptions? _providers;

    /// <summary>The map of a host without realm schemes.</summary>
    public GenericOidcSchemeMap()
    {
    }

    internal GenericOidcSchemeMap(Autheris.Domain.Options.AuthenticationOptions providers) => _providers = providers;

    private readonly Dictionary<string, string> _schemeByIssuer = new(StringComparer.Ordinal);

    private readonly Dictionary<string, Autheris.Domain.Options.Security.IdentityRealmConfigOptions> _realmByScheme = new(StringComparer.Ordinal);

    /// <summary>
    /// Whether a realm authenticates through a scheme of its own: it lists issuers and has subject roles, a static key file, or audiences with a
    /// metadata address. A realm that only refines tokens of the enabled Entra ID or AD FS provider (same issuer) stays with the provider's
    /// scheme, whose client and scope rules keep applying.
    /// </summary>
    internal bool RequiresScheme(IdentityRealmConfigOptions realm) =>
        realm.Kind == IdentityRealmKind.GenericOidc && realm.Issuers is { Count: > 0 }
        && (realm.SubjectRoles is { Count: > 0 } || realm.Jwks is not null
            || (realm.Audiences is { Count: > 0 } && !string.IsNullOrWhiteSpace(realm.MetadataAddress) && !realm.Issuers.Exists(IsProviderIssuer)));

    private bool IsProviderIssuer(string issuer) =>
        (_providers?.EntraId is { Enabled: true } entra && TokenPolicySelector.EntraIssuers(entra).Contains(issuer))
        || (_providers?.Adfs is { Enabled: true } adfs && TokenPolicySelector.AdfsIssuers(adfs).Contains(issuer));

    public bool IsEmpty => _schemeByIssuer.Count == 0;

    public static string SchemeName(string realmId) => SchemePrefix + realmId;

    internal void Add(string issuer, string scheme)
    {
        if (!_schemeByIssuer.TryAdd(issuer, scheme))
        {
            throw new InvalidOperationException("A GenericOidc issuer is configured for more than one realm.");
        }
    }

    internal void AddRealm(string scheme, Autheris.Domain.Options.Security.IdentityRealmConfigOptions realm) => _realmByScheme[scheme] = realm;

    /// <summary>The realm whose scheme validated a token (its scope policy applies to the principal).</summary>
    public bool TryGetRealm(string scheme, out Autheris.Domain.Options.Security.IdentityRealmConfigOptions realm)
    {
        if (_realmByScheme.TryGetValue(scheme, out var found))
        {
            realm = found;
            return true;
        }

        realm = null!;
        return false;
    }

    public bool TryGetScheme(string issuer, out string scheme)
    {
        if (issuer is not null && _schemeByIssuer.TryGetValue(issuer, out var found))
        {
            scheme = found;
            return true;
        }

        scheme = string.Empty;
        return false;
    }
}
