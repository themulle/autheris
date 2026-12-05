namespace Autheris.Application.Security;

using System;

/// <summary>
/// SR-H-03: Namespace policy for secret references of API-registered datasources. A client-supplied
/// <c>Auth.SecretRef</c> is never used verbatim as vault key: it may only point into the caller's own
/// <c>datasource:{domain}:</c> namespace. Everything else (well-known secrets, configuration keys, environment
/// variables, <c>file:</c> references) is reserved for operator configuration and refused fail-closed.
/// </summary>
public static class DatasourceSecretRefPolicy
{
    public const string Namespace = "datasource:";

    /// <summary>True when the reference lies inside the server-managed datasource namespace.</summary>
    public static bool IsInDatasourceNamespace(string? secretRef) =>
        !string.IsNullOrWhiteSpace(secretRef) &&
        secretRef.Length > Namespace.Length &&
        secretRef.StartsWith(Namespace, StringComparison.OrdinalIgnoreCase) &&
        !HasControlOrTraversal(secretRef);

    /// <summary>Builds the namespace prefix <c>datasource:{domain}:</c> for a domain.</summary>
    public static string DomainPrefix(string domain)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domain);
        if (domain.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException("Datasource domain must not contain ':'.", nameof(domain));
        }

        return $"{Namespace}{domain}:";
    }

    /// <summary>Reserved segment of the Git-sync secret namespace inside a domain.</summary>
    public const string GitSyncSegment = "_gitsync";

    /// <summary>
    /// Builds the Git-sync secret namespace prefix <c>datasource:{domain}:_gitsync:{sourceName}:</c>. A leading underscore
    /// is reserved for platform tenant ids (<c>TenantId.IsReserved</c>), so the segment can never collide with the
    /// tenant-bound server-managed refs <c>datasource:{domain}:{tenant}:{name}:auth_secret</c> or the ingestion refs
    /// <c>apikey|bearer|oauth2:{guid}</c>. Binding to the source name keeps one Git source from using another source's secret.
    /// </summary>
    public static string GitSyncSourcePrefix(string domain, string sourceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        if (sourceName.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException("Source name must not contain ':'.", nameof(sourceName));
        }

        return $"{DomainPrefix(domain)}{GitSyncSegment}:{sourceName}:";
    }

    /// <summary>Maximum length of a persisted secret reference (bounded by the primary-key size of the secret store).</summary>
    public const int MaxRefLength = 450;

    /// <summary>
    /// Canonical form of a datasource reference: ASCII only, at most <see cref="MaxRefLength"/> characters, no control or whitespace
    /// characters, lower-cased. Non-ASCII references are refused because invariant lower-casing maps some of them (for example the Kelvin sign)
    /// onto ASCII letters and would alias another reference.
    /// </summary>
    public static bool TryCanonicalize(string? secretRef, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrEmpty(secretRef) || secretRef.Length > MaxRefLength)
        {
            return false;
        }

        foreach (var c in secretRef)
        {
            if (c > 0x7E || c <= 0x20)
            {
                return false;
            }
        }

        canonical = secretRef.ToLowerInvariant();
        return true;
    }

    /// <summary>True when the third segment of a <c>datasource:{domain}:{segment}:...</c> reference is the reserved Git-sync segment.</summary>
    public static bool IsGitSyncRef(string? secretRef)
    {
        if (string.IsNullOrEmpty(secretRef))
        {
            return false;
        }

        var parts = secretRef.Split(':', 4);
        return parts.Length >= 3 &&
               string.Equals(parts[0], "datasource", StringComparison.OrdinalIgnoreCase) &&
               string.Equals(parts[2], GitSyncSegment, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// <see cref="ValidateClientRef"/> for the API registration paths: additionally refuses non-canonical references and anything inside the
    /// operator-provisioned Git-sync namespace, so a tenant can never bind such a secret to an API-registered descriptor.
    /// </summary>
    public static void ValidateApiClientRef(string? secretRef, string requiredPrefix)
    {
        ValidateClientRef(secretRef, requiredPrefix);
        if (string.IsNullOrWhiteSpace(secretRef))
        {
            return;
        }

        if (!TryCanonicalize(secretRef, out var canonical) || IsGitSyncRef(canonical))
        {
            throw new ArgumentException("Auth.SecretRef must be empty or inside the datasource's own secret namespace.", nameof(secretRef));
        }
    }

    private static readonly string[] OperatorConfigRoots =
    [
        "Gateway:",
        "ConnectionStrings:",
        "Authentication:"
    ];

    /// <summary>
    /// Validates a client-supplied reference against <paramref name="requiredPrefix"/> (e.g. from
    /// <see cref="DomainPrefix"/>). Null/empty means "server generates"; anything else outside the prefix is rejected.
    /// Rejects any client reference containing known operator configuration roots in its remainder.
    /// </summary>
    public static void ValidateClientRef(string? secretRef, string requiredPrefix)
    {
        if (string.IsNullOrWhiteSpace(secretRef))
        {
            return;
        }

        if (!secretRef.StartsWith(requiredPrefix, StringComparison.OrdinalIgnoreCase) ||
            secretRef.Length == requiredPrefix.Length ||
            HasControlOrTraversal(secretRef))
        {
            throw new ArgumentException("Auth.SecretRef must be empty or inside the datasource's own secret namespace.", nameof(secretRef));
        }

        var remainder = secretRef[requiredPrefix.Length..];
        foreach (var root in OperatorConfigRoots)
        {
            if (remainder.Contains(root, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("Auth.SecretRef must not contain operator configuration root keys.", nameof(secretRef));
            }
        }
    }

    /// <summary>GHSA-v5c2: the domain is the caller's own tenant unless the caller is a canonical ClusterAdmin.</summary>
    public static void RequireOwnDomain(string domain, string? tenant, bool isClusterAdmin)
    {
        if (!isClusterAdmin && !string.Equals(domain.Trim(), tenant, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("The datasource domain must be the caller's own tenant.");
        }
    }

    /// <summary>Builds the tenant-bound server-managed ref <c>datasource:{domain}:{tenant}:{name}:auth_secret</c> and refuses an existing one.</summary>
    public static string NewAuthSecretRef(Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider provider, string domain, string? tenant, string name)
    {
        var secretRef = $"{DomainPrefix(domain.ToLowerInvariant())}{(tenant ?? Autheris.Domain.Common.TenantId.Platform.Value).ToLowerInvariant()}:{name.ToLowerInvariant()}:auth_secret";
        ThrowIfExists(provider, secretRef);
        return secretRef;
    }

    /// <summary>
    /// GHSA-v5c2: the single fail-closed place that refuses to replace an existing secret. Only a definite "not found" counts as absent;
    /// any other provider failure is treated as existing. The provider's own write is an atomic insert-if-absent, so the check-then-set gap cannot overwrite.
    /// </summary>
    public static void ThrowIfExists(Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider provider, string secretRef)
    {
        bool exists;
        try
        {
            exists = provider.GetSecretBytes(secretRef) is { Length: > 0 };
        }
        catch (System.Collections.Generic.KeyNotFoundException)
        {
            exists = false;
        }
        catch (Exception)
        {
            exists = true;
        }

        if (exists)
        {
            throw new ArgumentException("An existing secret reference is never overwritten.", nameof(secretRef));
        }
    }

    private static bool HasControlOrTraversal(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return value.Contains("..", StringComparison.Ordinal);
    }
}
