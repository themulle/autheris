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
    /// is reserved for this segment, so it can never collide with a server-managed ref
    /// <c>datasource:{domain}:{name}:auth_secret</c> (which has no further segment after the name) or the ingestion refs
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

    /// <summary>
    /// #1935: reserved segment of the HTTP plugin secret namespace inside a domain. Like <see cref="GitSyncSegment"/> it is operator-provisioned
    /// (file mount only) and kept apart from it: credentials of a declarative HTTP source are bound to its base URL, while plugin code chooses
    /// the destination itself.
    /// </summary>
    public const string PluginSegment = "_plugin";

    /// <summary>Builds the plugin secret namespace prefix <c>datasource:{domain}:_plugin:{sourceName}:</c> of a Git-synced plugin source.</summary>
    public static string PluginSourcePrefix(string domain, string sourceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        if (sourceName.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException("Source name must not contain ':'.", nameof(sourceName));
        }

        return $"{DomainPrefix(domain)}{PluginSegment}:{sourceName}:";
    }

    /// <summary>True when the third segment of a <c>datasource:{domain}:{segment}:...</c> reference is the reserved plugin segment.</summary>
    public static bool IsPluginRef(string? secretRef) => HasThirdSegment(secretRef, PluginSegment);

    /// <summary>
    /// #1935: reserved segment of the server-managed plugin secret namespace: rows of the encrypted datasource secret store, written only
    /// through the plugin secret API (create and audited replace). A separate segment from <see cref="PluginSegment"/>, so a mounted file
    /// and a stored row can never shadow each other.
    /// </summary>
    public const string PluginStoreSegment = "_pluginstore";

    /// <summary>Builds the server-managed plugin secret prefix <c>datasource:{domain}:_pluginstore:{sourceName}:</c>.</summary>
    public static string PluginStoreSourcePrefix(string domain, string sourceName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceName);
        if (sourceName.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException("Source name must not contain ':'.", nameof(sourceName));
        }

        return $"{DomainPrefix(domain)}{PluginStoreSegment}:{sourceName}:";
    }

    /// <summary>True when the third segment of a <c>datasource:{domain}:{segment}:...</c> reference is the server-managed plugin segment.</summary>
    public static bool IsPluginStoreRef(string? secretRef) => HasThirdSegment(secretRef, PluginStoreSegment);

    /// <summary>
    /// True for every reserved namespace (Git sync, mounted plugin secrets, stored plugin secrets): none of them can be written through the
    /// generic secret write or bound by an API registration path.
    /// </summary>
    public static bool IsReservedRef(string? secretRef) => IsOperatorProvisionedRef(secretRef) || IsPluginStoreRef(secretRef);

    /// <summary>True for the operator-provisioned (file-mounted) namespaces: Git sync and HTTP plugins.</summary>
    public static bool IsOperatorProvisionedRef(string? secretRef) => IsGitSyncRef(secretRef) || IsPluginRef(secretRef);

    /// <summary>Suffix of the client secret key that belongs to an OAuth2 password-grant reference (the reference itself holds the user password).</summary>
    public const string PasswordGrantClientSecretSuffix = "-client-secret";

    /// <summary>
    /// Builds the client secret reference of an OAuth2 password-grant source: <c>&lt;secretRef&gt;-client-secret</c> in the same namespace.
    /// Only a suffix is appended, so the derived reference stays inside the namespace of <paramref name="passwordSecretRef"/>.
    /// </summary>
    public static string PasswordGrantClientSecretRef(string passwordSecretRef)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passwordSecretRef);
        return passwordSecretRef.Trim() + PasswordGrantClientSecretSuffix;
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

    /// <summary>
    /// #1936: true for a canonical reference whose value lives in the encrypted secret store (every datasource reference except the
    /// operator-mounted Git-sync and plugin namespaces) and whose domain segment is a valid domain.
    /// </summary>
    public static bool IsStoredRef(string? canonical) =>
        IsInDatasourceNamespace(canonical) && !IsOperatorProvisionedRef(canonical) && TryGetDomain(canonical, out _);

    /// <summary>#1936: the domain segment of <c>datasource:{domain}:...</c> (lower-case ASCII letters, digits, '_' and '-', 1..64 characters).</summary>
    public static bool TryGetDomain(string? canonical, out string domain)
    {
        domain = string.Empty;
        if (string.IsNullOrEmpty(canonical) || !canonical.StartsWith(Namespace, StringComparison.Ordinal))
        {
            return false;
        }

        var end = canonical.IndexOf(':', Namespace.Length, StringComparison.Ordinal);
        var length = end - Namespace.Length;
        if (end < 0 || length is < 1 or > 64 || end == canonical.Length - 1)
        {
            return false;
        }

        foreach (var c in canonical.AsSpan(Namespace.Length, length))
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-'))
            {
                return false;
            }
        }

        domain = canonical.Substring(Namespace.Length, length);
        return true;
    }

    /// <summary>True when the third segment of a <c>datasource:{domain}:{segment}:...</c> reference is the reserved Git-sync segment.</summary>
    public static bool IsGitSyncRef(string? secretRef) => HasThirdSegment(secretRef, GitSyncSegment);

    private static bool HasThirdSegment(string? secretRef, string segment)
    {
        if (string.IsNullOrEmpty(secretRef))
        {
            return false;
        }

        var parts = secretRef.Split(':', 4);
        return parts.Length >= 3 &&
               string.Equals(parts[0], "datasource", StringComparison.OrdinalIgnoreCase) &&
               string.Equals(parts[2], segment, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// <see cref="ValidateClientRef"/> for the API registration paths: additionally refuses non-canonical references and anything inside the
    /// reserved Git-sync and plugin namespaces, so an API caller can never bind such a secret to an API-registered descriptor.
    /// </summary>
    public static void ValidateApiClientRef(string? secretRef, string requiredPrefix)
    {
        ValidateClientRef(secretRef, requiredPrefix);
        if (string.IsNullOrWhiteSpace(secretRef))
        {
            return;
        }

        if (!TryCanonicalize(secretRef, out var canonical) || IsReservedRef(canonical))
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

    /// <summary>Builds the server-managed ref <c>datasource:{domain}:{name}:auth_secret</c> and refuses an existing one.</summary>
    public static string NewAuthSecretRef(Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider provider, string domain, string name)
    {
        var secretRef = $"{DomainPrefix(domain.ToLowerInvariant())}{name.ToLowerInvariant()}:auth_secret";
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
