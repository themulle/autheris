using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// AES-256-GCM envelope for server-managed datasource secrets. The key is derived from the operator key-encryption secret with
/// HKDF-SHA256 (domain separated). The additional authenticated data is the canonical requested reference, so a row copied to another
/// reference fails authentication. Every failure surfaces as one generic <see cref="InvalidOperationException"/>.
/// </summary>
internal sealed class DatasourceSecretCipher(IKeyVaultSecretProvider kekSource)
{
    public const string KekSecretRef = "datasource-secret-kek";
    public const string UnavailableMessage = "Datasource secret storage is unavailable.";

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MinKekBytes = 32;
    private static readonly byte[] HkdfInfo = Encoding.ASCII.GetBytes("autheris:datasource-secrets:v1");
    private const string AadPrefix = "autheris:datasource-secret:v1|";

    private readonly IKeyVaultSecretProvider _kekSource = kekSource ?? throw new ArgumentNullException(nameof(kekSource));
    private byte[]? _derivedKey;
    private string? _kekId;

    /// <summary>True when a usable key-encryption secret could be resolved. A missing key is never latched.</summary>
    public bool IsAvailable => TryGetKey(out var key, out _) && Zero(key);

    /// <summary>Identifier of the current derived key, or null when unavailable.</summary>
    public string? KekId => TryGetKey(out var key, out var id) && Zero(key) ? id : null;

    public byte[] Encrypt(string normalizedRef, ReadOnlySpan<byte> plaintext)
    {
        if (!TryGetKey(out var key, out _))
        {
            throw Unavailable();
        }

        try
        {
            var blob = new byte[NonceSize + TagSize + plaintext.Length];
            var nonce = blob.AsSpan(0, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var gcm = new AesGcm(key, TagSize);
            gcm.Encrypt(nonce, plaintext, blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), Aad(normalizedRef));
            return blob;
        }
        catch (Exception)
        {
            throw Unavailable();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public byte[] Decrypt(string normalizedRef, string kekId, byte[] blob)
    {
        if (blob is null || blob.Length < NonceSize + TagSize || !TryGetKey(out var key, out var currentId))
        {
            throw Unavailable();
        }

        if (!string.Equals(kekId, currentId, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(key);
            throw Unavailable();
        }

        var plaintext = new byte[blob.Length - NonceSize - TagSize];
        try
        {
            using var gcm = new AesGcm(key, TagSize);
            gcm.Decrypt(blob.AsSpan(0, NonceSize), blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), plaintext, Aad(normalizedRef));
            return plaintext;
        }
        catch (Exception)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw Unavailable();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] Aad(string normalizedRef) => Encoding.UTF8.GetBytes(AadPrefix + normalizedRef);

    private static bool Zero(byte[] key)
    {
        CryptographicOperations.ZeroMemory(key);
        return true;
    }

    private static InvalidOperationException Unavailable() => new(UnavailableMessage);

    private bool TryGetKey(out byte[] key, out string kekId)
    {
        var cachedKey = Volatile.Read(ref _derivedKey);
        var cachedId = Volatile.Read(ref _kekId);
        if (cachedKey is not null && cachedId is not null)
        {
            key = (byte[])cachedKey.Clone();
            kekId = cachedId;
            return true;
        }

        key = [];
        kekId = string.Empty;
        byte[]? kek = null;
        try
        {
            kek = _kekSource.GetSecretBytes(KekSecretRef);
            if (kek is null || kek.Length < MinKekBytes)
            {
                return false;
            }

            var derived = HKDF.DeriveKey(HashAlgorithmName.SHA256, kek, 32, salt: [], info: HkdfInfo);
            var id = Convert.ToHexStringLower(SHA256.HashData(derived))[..16];
            Volatile.Write(ref _kekId, id);
            Volatile.Write(ref _derivedKey, derived);
            key = (byte[])derived.Clone();
            kekId = id;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            if (kek is not null)
            {
                CryptographicOperations.ZeroMemory(kek);
            }
        }
    }
}
