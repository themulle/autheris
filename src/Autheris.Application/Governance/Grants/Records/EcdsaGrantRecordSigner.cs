namespace Autheris.Application.Governance.Grants.Records;

using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Security.Signing;

public sealed class EcdsaGrantRecordSigner : IGrantRecordSigner, IDisposable
{
    private readonly IAsymmetricSigner? _activeSigner;
    private readonly Dictionary<string, ECDsa> _verificationKeys;
    private readonly string? _unavailableReason;

    private EcdsaGrantRecordSigner(IAsymmetricSigner? activeSigner, string activeKeyId, Dictionary<string, ECDsa> verificationKeys, string? unavailableReason) =>
        (_activeSigner, ActiveKeyId, _verificationKeys, _unavailableReason) = (activeSigner, activeKeyId, verificationKeys, unavailableReason);

    public string ActiveKeyId { get; }

    public static EcdsaGrantRecordSigner FromPem(string? activePrivateKeyPem, string? activeKeyId = null, IReadOnlyDictionary<string, string>? previousPublicKeysPem = null)
    {
        var keys = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        try
        {
            if (previousPublicKeysPem is not null)
                foreach (var (keyId, pem) in previousPublicKeysPem)
                    if (!string.IsNullOrWhiteSpace(keyId) && !string.IsNullOrWhiteSpace(pem)) keys[keyId.Trim()] = ImportKey(pem, false);
            if (string.IsNullOrWhiteSpace(activePrivateKeyPem))
                return new EcdsaGrantRecordSigner(null, activeKeyId ?? string.Empty, keys, "No grant record signing key configured.");
            using var privateKey = ImportKey(activePrivateKeyPem, true);
            var resolvedId = ResolveKeyId(activeKeyId, privateKey.ExportSubjectPublicKeyInfo());
            keys[resolvedId] = ImportKey(privateKey.ExportSubjectPublicKeyInfoPem(), false);
            return new EcdsaGrantRecordSigner(PemAsymmetricSigner.FromPem(activePrivateKeyPem, keyId: resolvedId), resolvedId, keys, null);
        }
        catch (InvalidOperationException) { foreach (var k in keys.Values) k.Dispose(); throw; }
        catch (Exception) { foreach (var k in keys.Values) k.Dispose(); return new(null, activeKeyId ?? string.Empty, new(StringComparer.Ordinal), "Invalid grant record ECDSA P-256 signing key."); }
    }

    /// <summary>
    /// Builds the grant-record signer over an external ES256 signer (for example an Azure Key Vault key whose private part never enters
    /// the process). Its public key becomes the active verification key; <paramref name="previousPublicKeysPem"/> keep rotated keys verifiable.
    /// </summary>
    public static EcdsaGrantRecordSigner FromSigner(IAsymmetricSigner signer, string? activeKeyId = null, IReadOnlyDictionary<string, string>? previousPublicKeysPem = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        if (signer.Algorithm != AsymmetricSignatureAlgorithm.Es256 || !signer.CanSign)
            throw new InvalidOperationException("Grant record signing requires an ECDSA P-256 (ES256) signing key.");
        var keys = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        try
        {
            if (previousPublicKeysPem is not null)
                foreach (var (keyId, pem) in previousPublicKeysPem)
                    if (!string.IsNullOrWhiteSpace(keyId) && !string.IsNullOrWhiteSpace(pem)) keys[keyId.Trim()] = ImportKey(pem, false);
            var publicKeyInfo = signer.ExportSubjectPublicKeyInfo();
            var resolvedId = ResolveKeyId(activeKeyId, publicKeyInfo);
            var active = ECDsa.Create();
            if (keys.Remove(resolvedId, out var replaced)) replaced.Dispose();
            keys[resolvedId] = active;
            active.ImportSubjectPublicKeyInfo(publicKeyInfo, out _);
            if (active.KeySize != 256) throw new InvalidOperationException($"Grant record signing requires ECDSA P-256 (got {active.KeySize}-bit key).");
            return new EcdsaGrantRecordSigner(signer, resolvedId, keys, null);
        }
        catch { foreach (var k in keys.Values) k.Dispose(); throw; }
    }

    private static string ResolveKeyId(string? configuredKeyId, byte[] publicKeyInfo) =>
        !string.IsNullOrWhiteSpace(configuredKeyId) ? (configuredKeyId.Trim() is var t && t.Length <= 64 ? t : t[..64])
            : Convert.ToHexStringLower(SHA256.HashData(publicKeyInfo))[..16];

    public static EcdsaGrantRecordSigner CreateEphemeral(string? activeKeyId = null, IReadOnlyDictionary<string, string>? previousPublicKeysPem = null)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return FromPem(ecdsa.ExportPkcs8PrivateKeyPem(), activeKeyId, previousPublicKeysPem);
    }

    public static EcdsaGrantRecordSigner Unavailable(string reason) => new(null, string.Empty, new(StringComparer.Ordinal), reason);

    public static void EnsureSeparateFromAuditKey(string signingKeyMaterial, ReadOnlySpan<byte> auditHmacKeyBytes)
    {
        if (string.IsNullOrWhiteSpace(signingKeyMaterial) || auditHmacKeyBytes.IsEmpty) return;
        var signingUtf8 = Encoding.UTF8.GetBytes(signingKeyMaterial.Trim());
        if (CryptographicOperations.FixedTimeEquals(signingUtf8, auditHmacKeyBytes) ||
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(signingUtf8), SHA256.HashData(auditHmacKeyBytes)))
            throw new InvalidOperationException("Security critical: Grant record signing key must be distinct from the audit HMAC key.");
    }

    public void EnsureSigningKeyAvailable()
    {
        if (_activeSigner is null) throw new GrantRecordUnavailableException(_unavailableReason ?? "Grant record signing key is unavailable.");
    }

    public GrantSignatureResult Sign(ReadOnlySpan<byte> data)
    {
        EnsureSigningKeyAvailable();
        try { return new GrantSignatureResult(Convert.ToBase64String(_activeSigner!.SignData(data)), ActiveKeyId); }
        catch (CryptographicException ex) { throw new GrantRecordUnavailableException("Grant record signing failed (fail-closed).", ex); }
    }

    public bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId)
    {
        if (string.IsNullOrWhiteSpace(signatureBase64) || string.IsNullOrWhiteSpace(keyId) || !_verificationKeys.TryGetValue(keyId, out var key)) return false;
        try { return key.VerifyData(data, Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256); }
        catch (Exception ex) when (ex is FormatException or CryptographicException) { return false; }
    }

    public IReadOnlyList<GrantPublicKeyJwk> GetPublicKeys()
    {
        if (_verificationKeys.Count == 0) return Array.Empty<GrantPublicKeyJwk>();
        var list = new List<GrantPublicKeyJwk>(_verificationKeys.Count);
        if (!string.IsNullOrEmpty(ActiveKeyId) && _verificationKeys.TryGetValue(ActiveKeyId, out var activeKey))
            list.Add(ToJwk(ActiveKeyId, activeKey));
        foreach (var (keyId, key) in _verificationKeys)
            if (!string.Equals(keyId, ActiveKeyId, StringComparison.Ordinal))
                list.Add(ToJwk(keyId, key));
        return list;
    }

    private static GrantPublicKeyJwk ToJwk(string keyId, ECDsa key)
    {
        var p = key.ExportParameters(false);
        return new GrantPublicKeyJwk("EC", "P-256", "sig", "ES256", keyId, ToBase64Url(p.Q.X), ToBase64Url(p.Q.Y));
    }

    private static string ToBase64Url(byte[]? bytes) =>
        bytes is null ? string.Empty : Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public void Dispose() { (_activeSigner as IDisposable)?.Dispose(); foreach (var k in _verificationKeys.Values) k.Dispose(); _verificationKeys.Clear(); }

    private static ECDsa ImportKey(string pem, bool requirePrivate)
    {
        var ecdsa = ECDsa.Create();
        try { ecdsa.ImportFromPem(pem); if (ecdsa.KeySize != 256) throw new InvalidOperationException($"Grant record signing requires ECDSA P-256 (got {ecdsa.KeySize}-bit key)."); if (requirePrivate) _ = ecdsa.ExportParameters(true); return ecdsa; }
        catch { ecdsa.Dispose(); throw; }
    }
}
