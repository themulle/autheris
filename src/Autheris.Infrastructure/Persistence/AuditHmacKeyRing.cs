using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The audit HMAC keys of one gateway: the active key (and its optional id) that hashes new entries, retired keys that still verify
/// older entries by their stored key id, and the legacy key for entries written without a key id. An unknown key id never resolves
/// to any key (fail closed).
/// </summary>
internal sealed partial class AuditHmacKeyRing
{
    /// <summary>Reserved retired-key id that names the key of entries written without a key id.</summary>
    public const string LegacyKeyId = "legacy";

    private readonly Dictionary<string, byte[]> _keys;

    private AuditHmacKeyRing(string? activeKeyId, byte[] activeKey, byte[] legacyKey, Dictionary<string, byte[]> keys)
    {
        ActiveKeyId = activeKeyId;
        ActiveKey = activeKey;
        LegacyKey = legacyKey;
        _keys = keys;
    }

    /// <summary>The id stamped on new entries; null keeps the unversioned layout.</summary>
    public string? ActiveKeyId { get; }

    public byte[] ActiveKey { get; }

    /// <summary>The key of entries without a key id (the retired <c>legacy</c> key, or the active key when none is configured).</summary>
    public byte[] LegacyKey { get; }

    /// <summary>A ring with one unversioned key (no key ids): the layout before key rotation.</summary>
    public static AuditHmacKeyRing Single(byte[] key) => Create(null, key, null);

    /// <summary>Builds the ring; throws on a malformed or reserved key id, or a retired key that repeats the active id.</summary>
    public static AuditHmacKeyRing Create(string? activeKeyId, byte[] activeKey, IReadOnlyDictionary<string, byte[]>? retiredKeys)
    {
        ArgumentNullException.ThrowIfNull(activeKey);
        var activeId = string.IsNullOrWhiteSpace(activeKeyId) ? null : activeKeyId.Trim();
        if (activeId is not null && (!IsValidKeyId(activeId) || string.Equals(activeId, LegacyKeyId, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Security critical: the audit HMAC key id must be 1-64 characters of A-Z a-z 0-9 . _ - and not 'legacy'.");
        }

        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        byte[]? legacy = null;
        foreach (var (id, key) in retiredKeys ?? new Dictionary<string, byte[]>())
        {
            var trimmed = id?.Trim() ?? string.Empty;
            if (string.Equals(trimmed, LegacyKeyId, StringComparison.OrdinalIgnoreCase))
            {
                legacy = key;
                continue;
            }

            if (!IsValidKeyId(trimmed) || string.Equals(trimmed, activeId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Security critical: a retired audit HMAC key id is malformed or repeats the active key id.");
            }

            keys[trimmed] = key;
        }

        if (activeId is not null)
        {
            keys[activeId] = activeKey;
        }

        return new AuditHmacKeyRing(activeId, activeKey, legacy ?? activeKey, keys);
    }

    /// <summary>
    /// Builds the ring of the governance store: the active key with <see cref="GovernanceDbOptions.AuditHmacKeyId"/> and the retired
    /// keys of <see cref="GovernanceDbOptions.AuditHmacRetiredKeyVaultRefs"/>. A configured retired key that cannot be loaded fails
    /// startup, because its entries could not be verified.
    /// </summary>
    public static AuditHmacKeyRing FromOptions(GovernanceDbOptions? db, byte[] activeKey, IKeyVaultSecretProvider? secretProvider, bool isDevOrTest)
    {
        Dictionary<string, byte[]>? retired = null;
        if (db?.AuditHmacRetiredKeyVaultRefs is { Count: > 0 } refs)
        {
            if (secretProvider == null)
            {
                throw new InvalidOperationException("Security critical: retired audit HMAC keys are configured but no secret provider is available.");
            }

            retired = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var (keyId, secretRef) in refs)
            {
                var key = secretProvider.GetSecretBytes(secretRef);
                Autheris.Application.Security.SecretKeyRequirements.EnsureMinimumLength(key, "A retired audit HMAC key (AuditHmacRetiredKeyVaultRefs)", isDevOrTest);
                retired[keyId] = key;
            }
        }

        return Create(db?.AuditHmacKeyId, activeKey, retired);
    }

    /// <summary>The HKDF sub-key that signs the chain anchor HMAC for <paramref name="auditHmacKey"/>.</summary>
    public static byte[] DeriveAnchorKey(byte[] auditHmacKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, auditHmacKey, 32, info: "Autheris:AuditAnchor:v1"u8.ToArray());

    /// <summary>The HKDF sub-key that authenticates the audit chain verdict shared between replicas (own purpose label).</summary>
    public static byte[] DeriveVerdictKey(byte[] auditHmacKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, auditHmacKey, 32, info: "Autheris:AuditChainVerdict:v1"u8.ToArray());

    public static bool IsValidKeyId(string? keyId) => keyId is not null && KeyIdPattern().IsMatch(keyId);

    /// <summary>
    /// Resolves the key of an entry: no key id selects the legacy key, a known id its key; an unknown or malformed id returns false.
    /// </summary>
    public bool TryResolve(string? keyId, out byte[] key)
    {
        if (keyId is null)
        {
            key = LegacyKey;
            return true;
        }

        return _keys.TryGetValue(keyId, out key!);
    }

    /// <summary>Every distinct key, the active key first: anchors and purge checkpoints carry no key id and verify against any of them.</summary>
    public IEnumerable<byte[]> VerificationKeys()
    {
        yield return ActiveKey;
        var seen = new List<byte[]> { ActiveKey };
        foreach (var key in _keys.Values.Append(LegacyKey))
        {
            if (!seen.Any(k => CryptographicOperations.FixedTimeEquals(k, key)))
            {
                seen.Add(key);
                yield return key;
            }
        }
    }

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();
}
