namespace Autheris.Application.Plugins;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;
using Autheris.Application.Security;

/// <summary>Why a plugin table's settings or secret references were refused.</summary>
public enum PluginTableConfigurationErrorKind
{
    /// <summary>A malformed key, name or value, or a limit was exceeded.</summary>
    Invalid,

    /// <summary>A setting looks like a secret (secret-like key or secret-shaped value); secrets are declared under <c>secrets</c>.</summary>
    PlaintextSecret,

    /// <summary>A secret reference lies outside the plugin source's namespace, or secrets are not accepted on this channel.</summary>
    SecretRefInvalid
}

/// <summary>A refused plugin table setting or secret reference. <see cref="Message"/> names keys, never values or references.</summary>
public sealed record PluginTableConfigurationError(PluginTableConfigurationErrorKind Kind, string Message);

/// <summary>
/// #1935: rules of the non-secret <c>settings</c> and the named <c>secrets</c> of an HTTP plugin table. Settings are scalar strings handed
/// to the plugin read-only; secrets are references into the operator-provisioned plugin namespace
/// <c>datasource:{domain}:_plugin:{sourceName}:{key}</c> (<see cref="DatasourceSecretRefPolicy.PluginSourcePrefix"/>) that the gateway
/// resolves per call through <see cref="IPluginSecrets"/>. Validation messages name keys, never values or references.
/// </summary>
public static partial class PluginTableConfiguration
{
    public const int MaxSettings = 32;
    public const int MaxSettingValueLength = 1024;
    public const int MaxSecrets = 16;

    private static readonly HashSet<string> SecretKeyNames = new(StringComparer.Ordinal)
    {
        "apikey", "bearertoken", "clientsecret", "secret", "password", "passwd", "pwd", "passphrase", "token", "accesstoken",
        "refreshtoken", "privatekey", "credential", "credentials", "connectionstring", "authorization", "signingkey", "encryptionkey"
    };

    private static readonly string[] SecretKeySuffixes =
    [
        "password", "passwd", "passphrase", "secret", "apikey", "privatekey", "accesstoken", "refreshtoken", "bearertoken", "credentials",
        "connectionstring", "signingkey", "encryptionkey"
    ];

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9_.-]{0,63}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex KeyRegex();

    [GeneratedRegex(@"\A[a-z0-9][a-z0-9_-]{0,63}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex SecretKeySegmentRegex();

    [GeneratedRegex(@"\A[a-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex DomainSegmentRegex();

    [GeneratedRegex(@"\A[a-z][a-z0-9_-]{0,62}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex SourceSegmentRegex();

    /// <summary>Whether <paramref name="key"/> is a well-formed setting key or secret name (<c>^[A-Za-z][A-Za-z0-9_.-]{0,63}$</c>).</summary>
    public static bool IsValidKey(string? key) => !string.IsNullOrEmpty(key) && KeyRegex().IsMatch(key);

    /// <summary>Whether a setting key names a credential (<c>password</c>, <c>apiKey</c>, <c>upstreamSecret</c>, ...).</summary>
    public static bool IsSecretLikeKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        Span<char> buffer = stackalloc char[key.Length];
        int length = 0;
        foreach (var ch in key)
        {
            if (ch is not '_' and not '-' and not '.' and not ' ')
            {
                buffer[length++] = char.ToLowerInvariant(ch);
            }
        }

        var normalized = new string(buffer[..length]);
        if (SecretKeyNames.Contains(normalized))
        {
            return true;
        }

        foreach (var suffix in SecretKeySuffixes)
        {
            if (normalized.EndsWith(suffix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Whether a setting value has the shape of a credential: a bearer or basic token, a JWT, URL credentials, a <c>key=value</c> secret,
    /// an AWS access key (the <see cref="SecretScrubber"/> patterns), or a <c>datasource:</c> secret reference.
    /// </summary>
    public static bool IsSecretShapedValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return value.TrimStart().StartsWith(DatasourceSecretRefPolicy.Namespace, StringComparison.OrdinalIgnoreCase) ||
               !string.Equals(SecretScrubber.Redact(value), value, StringComparison.Ordinal);
    }

    /// <summary>
    /// The secret namespace prefix of a Git-synced plugin source, or null when the domain or source name cannot hold plugin secrets
    /// (the file mount accepts lower-case <c>[a-z0-9_-]</c> domains and source names only).
    /// </summary>
    public static string? SecretPrefix(string? domain, string? sourceName)
    {
        var d = domain?.Trim().ToLowerInvariant();
        var s = sourceName?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(d) || string.IsNullOrEmpty(s) || !DomainSegmentRegex().IsMatch(d) || !SourceSegmentRegex().IsMatch(s))
        {
            return null;
        }

        return DatasourceSecretRefPolicy.PluginSourcePrefix(d, s);
    }

    /// <summary>
    /// Whether <paramref name="secretRef"/> is a canonical plugin reference inside <paramref name="prefix"/>
    /// (<c>datasource:{domain}:_plugin:{sourceName}:{key}</c>, key <c>^[a-z0-9][a-z0-9_-]{0,63}$</c>); <paramref name="canonical"/> is its
    /// lower-case form.
    /// </summary>
    public static bool IsRefInNamespace(string? secretRef, string prefix, out string canonical)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        canonical = string.Empty;
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef?.Trim(), out var lowered))
        {
            return false;
        }

        // the mounted-file namespace (prefix) or its server-managed twin (_pluginstore) of the same domain and source.
        var store = StorePrefixOf(prefix);
        var matched = lowered.StartsWith(prefix, StringComparison.Ordinal) ? prefix
            : store is not null && lowered.StartsWith(store, StringComparison.Ordinal) ? store
            : null;
        if (matched is null || !SecretKeySegmentRegex().IsMatch(lowered.AsSpan(matched.Length)))
        {
            return false;
        }

        canonical = lowered;
        return true;
    }

    /// <summary>
    /// Whether <paramref name="secretRef"/> is a well-formed server-managed plugin reference
    /// (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>) in canonical form; <paramref name="canonical"/> is its lower-case form.
    /// </summary>
    public static bool IsStoredPluginRef(string? secretRef, out string canonical)
    {
        canonical = string.Empty;
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef?.Trim(), out var lowered) || !DatasourceSecretRefPolicy.IsPluginStoreRef(lowered))
        {
            return false;
        }

        var parts = lowered.Split(':');
        if (parts.Length != 5 || SecretPrefix(parts[1], parts[3]) is not { } filePrefix ||
            !string.Equals(StorePrefixOf(filePrefix), $"{parts[0]}:{parts[1]}:{parts[2]}:{parts[3]}:", StringComparison.Ordinal) ||
            !SecretKeySegmentRegex().IsMatch(parts[4]))
        {
            return false;
        }

        canonical = lowered;
        return true;
    }

    private static string? StorePrefixOf(string filePrefix)
    {
        var marker = ":" + DatasourceSecretRefPolicy.PluginSegment + ":";
        var at = filePrefix.IndexOf(marker, StringComparison.Ordinal);
        return at < 0
            ? null
            : filePrefix[..at] + ":" + DatasourceSecretRefPolicy.PluginStoreSegment + ":" + filePrefix[(at + marker.Length)..];
    }

    /// <summary>
    /// Validates and normalizes declared settings: well-formed unique keys, at most <see cref="MaxSettings"/>, values of at most
    /// <see cref="MaxSettingValueLength"/> characters without control characters, no secret-like key and no secret-shaped value.
    /// </summary>
    public static bool TryNormalizeSettings(
        IReadOnlyDictionary<string, string?>? settings,
        out IReadOnlyDictionary<string, string>? normalized,
        out PluginTableConfigurationError? error)
    {
        normalized = null;
        error = null;
        if (settings is null || settings.Count == 0)
        {
            return true;
        }

        if (settings.Count > MaxSettings)
        {
            error = Invalid($"at most {MaxSettings.ToString(CultureInfo.InvariantCulture)} settings are allowed.");
            return false;
        }

        var result = new Dictionary<string, string>(settings.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (rawKey, rawValue) in settings)
        {
            var key = rawKey?.Trim();
            if (!IsValidKey(key))
            {
                error = Invalid("a settings key must match ^[A-Za-z][A-Za-z0-9_.-]{0,63}$.");
                return false;
            }

            if (IsSecretLikeKey(key!))
            {
                error = new PluginTableConfigurationError(
                    PluginTableConfigurationErrorKind.PlaintextSecret,
                    $"setting '{key}' names a credential; declare it under secrets as a reference.");
                return false;
            }

            var value = rawValue ?? string.Empty;
            if (value.Length > MaxSettingValueLength || HasControlCharacter(value))
            {
                error = Invalid($"setting '{key}' must be at most {MaxSettingValueLength.ToString(CultureInfo.InvariantCulture)} characters without control characters.");
                return false;
            }

            if (IsSecretShapedValue(value))
            {
                error = new PluginTableConfigurationError(
                    PluginTableConfigurationErrorKind.PlaintextSecret,
                    $"setting '{key}' has the shape of a credential; declare it under secrets as a reference.");
                return false;
            }

            if (!result.TryAdd(key!, value))
            {
                error = Invalid($"setting '{key}' is declared twice.");
                return false;
            }
        }

        normalized = result;
        return true;
    }

    /// <summary>
    /// Validates and normalizes declared secret references: well-formed unique names, at most <see cref="MaxSecrets"/>, and every reference
    /// canonical and inside <paramref name="prefix"/>. A null <paramref name="prefix"/> refuses any secret (the channel or scope cannot hold
    /// plugin secrets).
    /// </summary>
    public static bool TryNormalizeSecrets(
        IReadOnlyDictionary<string, string?>? secrets,
        string? prefix,
        out IReadOnlyDictionary<string, string>? normalized,
        out PluginTableConfigurationError? error)
    {
        normalized = null;
        error = null;
        if (secrets is null || secrets.Count == 0)
        {
            return true;
        }

        if (prefix is null)
        {
            error = new PluginTableConfigurationError(
                PluginTableConfigurationErrorKind.SecretRefInvalid,
                "secrets can only be declared through Git sync (kind: plugin) for a source whose domain and name are lower-case.");
            return false;
        }

        if (secrets.Count > MaxSecrets)
        {
            error = Invalid($"at most {MaxSecrets.ToString(CultureInfo.InvariantCulture)} secrets are allowed.");
            return false;
        }

        var result = new Dictionary<string, string>(secrets.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (rawName, rawRef) in secrets)
        {
            var name = rawName?.Trim();
            if (!IsValidKey(name))
            {
                error = Invalid("a secret name must match ^[A-Za-z][A-Za-z0-9_.-]{0,63}$.");
                return false;
            }

            if (!IsRefInNamespace(rawRef, prefix, out var canonical))
            {
                error = new PluginTableConfigurationError(
                    PluginTableConfigurationErrorKind.SecretRefInvalid,
                    $"secret '{name}' must reference the source's plugin secret namespace (datasource:{{domain}}:_plugin:{{sourceName}}:{{key}} or datasource:{{domain}}:_pluginstore:{{sourceName}}:{{key}}).");
                return false;
            }

            if (!result.TryAdd(name!, canonical))
            {
                error = Invalid($"secret '{name}' is declared twice.");
                return false;
            }
        }

        normalized = result;
        return true;
    }

    /// <summary>
    /// Settings given as JSON (Catalog API): strings are taken as written, numbers and booleans as their JSON text, null as empty. False
    /// when a value is an object or an array.
    /// </summary>
    public static bool TryReadJsonScalars(
        IReadOnlyDictionary<string, System.Text.Json.JsonElement>? raw,
        out Dictionary<string, string?>? settings)
    {
        settings = null;
        if (raw is null || raw.Count == 0)
        {
            return true;
        }

        var result = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in raw)
        {
            switch (value.ValueKind)
            {
                case System.Text.Json.JsonValueKind.String:
                    result[key] = value.GetString();
                    break;
                case System.Text.Json.JsonValueKind.Number:
                case System.Text.Json.JsonValueKind.True:
                case System.Text.Json.JsonValueKind.False:
                    result[key] = value.GetRawText();
                    break;
                case System.Text.Json.JsonValueKind.Null:
                    result[key] = string.Empty;
                    break;
                default:
                    return false;
            }
        }

        settings = result;
        return true;
    }

    /// <summary>Table-level entries override source-level entries with the same key (case-insensitive).</summary>
    public static Dictionary<string, string?>? Merge(IReadOnlyDictionary<string, string?>? source, IReadOnlyDictionary<string, string?>? table)
    {
        if ((source is null || source.Count == 0) && (table is null || table.Count == 0))
        {
            return null;
        }

        var merged = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var layer in new[] { source, table })
        {
            if (layer is null)
            {
                continue;
            }

            foreach (var (key, value) in layer)
            {
                merged[key?.Trim() ?? string.Empty] = value;
            }
        }

        return merged;
    }

    /// <summary>Order-independent equality of two stored maps (keys case-insensitive, values ordinal); null equals empty.</summary>
    public static bool MapsEqual(IReadOnlyDictionary<string, string>? left, IReadOnlyDictionary<string, string>? right)
    {
        var l = left ?? EmptyMap;
        var r = right ?? EmptyMap;
        if (l.Count != r.Count)
        {
            return false;
        }

        foreach (var (key, value) in l)
        {
            if (!TryGetIgnoreCase(r, key, out var other) || !string.Equals(value, other, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>A stable textual form of a stored map for plan hashes and state digests (sorted by key).</summary>
    public static string Canonical(IReadOnlyDictionary<string, string>? map)
    {
        if (map is null || map.Count == 0)
        {
            return string.Empty;
        }

        var keys = new List<string>(map.Keys);
        keys.Sort(StringComparer.OrdinalIgnoreCase);
        var parts = new List<string>(keys.Count);
        foreach (var key in keys)
        {
            parts.Add(System.Text.Json.JsonSerializer.Serialize(new[] { key.ToLowerInvariant(), map[key] }));
        }

        return string.Join(",", parts);
    }

    internal static readonly IReadOnlyDictionary<string, string> EmptyMap =
        new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

    private static bool TryGetIgnoreCase(IReadOnlyDictionary<string, string> map, string key, out string? value)
    {
        if (map.TryGetValue(key, out var direct))
        {
            value = direct;
            return true;
        }

        foreach (var (k, v) in map)
        {
            if (string.Equals(k, key, StringComparison.OrdinalIgnoreCase))
            {
                value = v;
                return true;
            }
        }

        value = null;
        return false;
    }

    private static bool HasControlCharacter(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    private static PluginTableConfigurationError Invalid(string message) => new(PluginTableConfigurationErrorKind.Invalid, message);
}
