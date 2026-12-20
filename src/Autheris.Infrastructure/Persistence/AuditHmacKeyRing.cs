using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;

namespace Autheris.Infrastructure.Persistence;

/// <summary>The role of an audit HMAC key in the ring; the order is the order the keys may follow each other along the chain.</summary>
internal enum AuditHmacKeyRole
{
    /// <summary>A retired key (or the <c>legacy</c> key of entries without a key id): verifies only its own range of the chain.</summary>
    Retired = 0,

    /// <summary>The active key that hashes new entries.</summary>
    Active = 1,

    /// <summary>The verify-only key of a two-phase rotation that succeeds the active key.</summary>
    Next = 2,
}

/// <summary>One key of the ring: its id (null for entries without a key id), role, HMAC key and derived anchor key.</summary>
internal sealed class AuditHmacKey
{
    public AuditHmacKey(string? id, byte[] key, AuditHmacKeyRole role)
    {
        Id = id;
        Key = key;
        Role = role;
        AnchorKey = AuditHmacKeyRing.DeriveAnchorKey(key);
    }

    public string? Id { get; }

    public byte[] Key { get; }

    public AuditHmacKeyRole Role { get; }

    /// <summary>The HKDF sub-key that signs the chain anchor HMAC with this key.</summary>
    public byte[] AnchorKey { get; }
}

/// <summary>
/// The audit HMAC keys of one gateway: the active key (and its optional id) that hashes new entries, the optional verify-only next key
/// of a two-phase rotation, retired keys that still verify older entries by their stored key id, and the legacy key for entries written
/// without a key id. An unknown key id never resolves to any key (fail closed). Along the chain the keys follow their role order
/// (retired, active, next) and a key never returns once another key followed it, so a retired key verifies only its own sequence range.
/// </summary>
internal sealed partial class AuditHmacKeyRing
{
    /// <summary>Reserved retired-key id that names the key of entries written without a key id.</summary>
    public const string LegacyKeyId = "legacy";

    private readonly Dictionary<string, AuditHmacKey> _keys;

    private AuditHmacKeyRing(AuditHmacKey active, AuditHmacKey? next, AuditHmacKey legacy, Dictionary<string, AuditHmacKey> keys, AuditHmacKey[] entries)
    {
        Active = active;
        Next = next;
        Legacy = legacy;
        _keys = keys;
        Entries = entries;
    }

    /// <summary>The id stamped on new entries; null keeps the unversioned layout.</summary>
    public string? ActiveKeyId => Active.Id;

    public byte[] ActiveKey => Active.Key;

    /// <summary>The key of entries without a key id (the retired <c>legacy</c> key, or the active key when none is configured).</summary>
    public byte[] LegacyKey => Legacy.Key;

    public AuditHmacKey Active { get; }

    /// <summary>The verify-only key that succeeds the active key (phase one of a rotation), or null.</summary>
    public AuditHmacKey? Next { get; }

    public AuditHmacKey Legacy { get; }

    /// <summary>Every distinct key entry: active first, then next, retired and legacy.</summary>
    public IReadOnlyList<AuditHmacKey> Entries { get; }

    /// <summary>A ring with one unversioned key (no key ids): the layout before key rotation.</summary>
    public static AuditHmacKeyRing Single(byte[] key) => Create(null, key, null);

    /// <summary>
    /// Builds the ring; throws on a malformed or reserved key id, a retired or next key that repeats another id, a retired <c>legacy</c>
    /// key without an active key id (new entries would carry no id and be verified with the legacy key), or a next key id without a key.
    /// </summary>
    public static AuditHmacKeyRing Create(
        string? activeKeyId,
        byte[] activeKey,
        IReadOnlyDictionary<string, byte[]>? retiredKeys,
        string? nextKeyId = null,
        byte[]? nextKey = null)
    {
        ArgumentNullException.ThrowIfNull(activeKey);
        var activeId = string.IsNullOrWhiteSpace(activeKeyId) ? null : activeKeyId.Trim();
        if (activeId is not null && !IsAssignableKeyId(activeId))
        {
            throw new InvalidOperationException("Security critical: the audit HMAC key id must be 1-64 characters of A-Z a-z 0-9 . _ - and not 'legacy'.");
        }

        var nextId = string.IsNullOrWhiteSpace(nextKeyId) ? null : nextKeyId.Trim();
        if ((nextId is null) != (nextKey is null or { Length: 0 }))
        {
            throw new InvalidOperationException("Security critical: the next audit HMAC key needs both a key id and a key.");
        }

        if (nextId is not null && (!IsAssignableKeyId(nextId) || string.Equals(nextId, activeId, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("Security critical: the next audit HMAC key id is malformed, reserved or repeats the active key id.");
        }

        var active = new AuditHmacKey(activeId, activeKey, AuditHmacKeyRole.Active);
        var keys = new Dictionary<string, AuditHmacKey>(StringComparer.Ordinal);
        var entries = new List<AuditHmacKey> { active };
        AuditHmacKey? legacy = null;
        foreach (var (id, key) in retiredKeys ?? new Dictionary<string, byte[]>())
        {
            var trimmed = id?.Trim() ?? string.Empty;
            if (string.Equals(trimmed, LegacyKeyId, StringComparison.OrdinalIgnoreCase))
            {
                if (activeId is null)
                {
                    throw new InvalidOperationException(
                        "Security critical: a retired 'legacy' audit HMAC key requires GovernanceDb:AuditHmacKeyId; without it new entries carry no key id and would be verified with the legacy key.");
                }

                legacy = new AuditHmacKey(null, key, AuditHmacKeyRole.Retired);
                continue;
            }

            if (!IsValidKeyId(trimmed) || string.Equals(trimmed, activeId, StringComparison.Ordinal) || string.Equals(trimmed, nextId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Security critical: a retired audit HMAC key id is malformed or repeats the active or next key id.");
            }

            var retired = new AuditHmacKey(trimmed, key, AuditHmacKeyRole.Retired);
            keys[trimmed] = retired;
            entries.Add(retired);
        }

        if (activeId is not null)
        {
            keys[activeId] = active;
        }

        AuditHmacKey? next = null;
        if (nextId is not null)
        {
            next = new AuditHmacKey(nextId, nextKey!, AuditHmacKeyRole.Next);
            keys[nextId] = next;
            entries.Insert(1, next);
        }

        if (legacy is not null)
        {
            entries.Add(legacy);
        }

        return new AuditHmacKeyRing(active, next, legacy ?? active, keys, [.. entries]);
    }

    /// <summary>
    /// Builds the ring of the governance store: the active key with <see cref="GovernanceDbOptions.AuditHmacKeyId"/>, the verify-only next
    /// key (<see cref="GovernanceDbOptions.AuditHmacNextKeyId"/>, <see cref="GovernanceDbOptions.AuditHmacNextKeyVaultRef"/>) and the retired
    /// keys of <see cref="GovernanceDbOptions.AuditHmacRetiredKeyVaultRefs"/>. A configured key that cannot be loaded fails startup, because
    /// its entries could not be verified.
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

        byte[]? next = null;
        if (!string.IsNullOrWhiteSpace(db?.AuditHmacNextKeyVaultRef))
        {
            if (secretProvider == null)
            {
                throw new InvalidOperationException("Security critical: a next audit HMAC key is configured but no secret provider is available.");
            }

            next = secretProvider.GetSecretBytes(db.AuditHmacNextKeyVaultRef);
            Autheris.Application.Security.SecretKeyRequirements.EnsureMinimumLength(next, "The next audit HMAC key (AuditHmacNextKeyVaultRef)", isDevOrTest);
        }

        return Create(db?.AuditHmacKeyId, activeKey, retired, db?.AuditHmacNextKeyId, next);
    }

    /// <summary>The HKDF sub-key that signs the chain anchor HMAC for <paramref name="auditHmacKey"/>.</summary>
    public static byte[] DeriveAnchorKey(byte[] auditHmacKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, auditHmacKey, 32, info: "Autheris:AuditAnchor:v1"u8.ToArray());

    /// <summary>The HKDF sub-key that authenticates the audit chain verdict shared between replicas (own purpose label).</summary>
    public static byte[] DeriveVerdictKey(byte[] auditHmacKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, auditHmacKey, 32, info: "Autheris:AuditChainVerdict:v1"u8.ToArray());

    public static bool IsValidKeyId(string? keyId) => keyId is not null && KeyIdPattern().IsMatch(keyId);

    private static bool IsAssignableKeyId(string keyId) =>
        IsValidKeyId(keyId) && !string.Equals(keyId, LegacyKeyId, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Resolves the key of an entry: no key id selects the legacy key, a known id its key; an unknown or malformed id returns false.
    /// </summary>
    public bool TryResolve(string? keyId, out byte[] key)
    {
        if (TryResolveEntry(keyId, out var entry))
        {
            key = entry.Key;
            return true;
        }

        key = null!;
        return false;
    }

    /// <summary>Resolves the key entry of a chain row (see <see cref="TryResolve"/>).</summary>
    public bool TryResolveEntry(string? keyId, out AuditHmacKey entry)
    {
        if (keyId is null)
        {
            entry = Legacy;
            return true;
        }

        return _keys.TryGetValue(keyId, out entry!);
    }

    /// <summary>Every distinct key, the active key first (purge checkpoint verification).</summary>
    public IEnumerable<byte[]> VerificationKeys()
    {
        var seen = new List<byte[]>(Entries.Count);
        foreach (var entry in Entries)
        {
            if (!seen.Exists(k => CryptographicOperations.FixedTimeEquals(k, entry.Key)))
            {
                seen.Add(entry.Key);
                yield return entry.Key;
            }
        }
    }

    [GeneratedRegex("^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();
}
