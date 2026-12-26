using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// AES-256-GCM envelope for server-managed datasource secrets. The key is derived from the operator key-encryption secret with
/// HKDF-SHA256 (domain separated). The additional authenticated data is the canonical requested reference, so a row copied to another
/// reference fails authentication. Every failure surfaces as one generic <see cref="InvalidOperationException"/>.
/// </summary>
/// <remarks>
/// #1936 key rotation: every row records the id of the derived key that encrypted it. New values are always encrypted under the primary
/// key (<see cref="KekSecretRef"/>). Two read-only keys exist for a rotation: the secondary key (<see cref="SecondaryKekSecretRef"/>)
/// stages the next key, and the previous key (<see cref="PreviousKekSecretRef"/>) is the one being rotated out (#2011 M-5). Only rows
/// under the previous key (or the primary) are ever moved to the primary key, so a replica that still runs with the staged
/// configuration never moves rows back. Decryption uses exactly the key whose id matches the row and fails closed when none does. All
/// keys are re-resolved after <see cref="KeyCacheTtl"/>, so a rotated mount or variable takes effect without a restart; a missing primary
/// key is never cached.
/// </remarks>
internal sealed class DatasourceSecretCipher(IKeyVaultSecretProvider kekSource, TimeProvider? timeProvider = null)
{
    public const string KekSecretRef = "datasource-secret-kek";

    /// <summary>
    /// #1936: the staged next key of a rotation, accepted for reading only (environment variable <c>DATASOURCE_SECRET_KEK_SECONDARY</c>).
    /// Rows under it are never re-encrypted (#2011 M-5).
    /// </summary>
    public const string SecondaryKekSecretRef = "datasource-secret-kek-secondary";

    /// <summary>
    /// #2011 M-5: the key being rotated out, accepted for reading; the maintenance job moves its rows to the primary key (environment
    /// variable <c>DATASOURCE_SECRET_KEK_PREVIOUS</c>).
    /// </summary>
    public const string PreviousKekSecretRef = "datasource-secret-kek-previous";

    public const string UnavailableMessage = "Datasource secret storage is unavailable.";

    /// <summary>#1936: upper bound for using a key after its source changed.</summary>
    public static readonly TimeSpan KeyCacheTtl = TimeSpan.FromSeconds(60);

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MinKekBytes = 32;
    private static readonly byte[] HkdfInfo = Encoding.ASCII.GetBytes("autheris:datasource-secrets:v1");
    private const string AadPrefix = "autheris:datasource-secret:v1|";

    private readonly IKeyVaultSecretProvider _kekSource = kekSource ?? throw new ArgumentNullException(nameof(kekSource));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private KeySet? _keys;

    private sealed record KeySet(
        byte[] Primary, string PrimaryId, byte[]? Secondary, string? SecondaryId, byte[]? Previous, string? PreviousId, DateTimeOffset ExpiresAt);

    /// <summary>True when a usable primary key-encryption secret could be resolved. A missing key is never latched.</summary>
    public bool IsAvailable => Keys() is not null;

    /// <summary>Identifier of the current primary derived key, or null when unavailable.</summary>
    public string? KekId => Keys()?.PrimaryId;

    /// <summary>True when a usable secondary key, different from the primary one, is configured.</summary>
    public bool HasSecondary => Keys()?.SecondaryId is not null;

    /// <summary>True when <paramref name="kekId"/> is the id of the current primary key.</summary>
    public bool IsPrimary(string? kekId) => Keys() is { } keys && string.Equals(keys.PrimaryId, kekId, StringComparison.Ordinal);

    /// <summary>#2011 M-5: true when <paramref name="kekId"/> is the id of the staged secondary key, whose rows are never moved.</summary>
    public bool IsSecondary(string? kekId) =>
        Keys() is { SecondaryId: { } secondaryId } && string.Equals(secondaryId, kekId, StringComparison.Ordinal);

    /// <param name="normalizedRef">The canonical reference the value belongs to.</param>
    /// <param name="plaintext">The value.</param>
    /// <param name="kekId">The key the value is encrypted with. It is stored next to the value: the primary key can change between two calls, and a value under another id is never readable again.</param>
    public byte[] Encrypt(string normalizedRef, ReadOnlySpan<byte> plaintext, out string kekId)
    {
        if (Keys() is not { } keys)
        {
            throw Unavailable();
        }

        kekId = keys.PrimaryId;

        try
        {
            var blob = new byte[NonceSize + TagSize + plaintext.Length];
            var nonce = blob.AsSpan(0, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var gcm = new AesGcm(keys.Primary, TagSize);
            gcm.Encrypt(nonce, plaintext, blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), Aad(normalizedRef));
            return blob;
        }
        catch (Exception)
        {
            throw Unavailable();
        }
    }

    public byte[] Decrypt(string normalizedRef, string kekId, byte[] blob)
    {
        if (blob is null || blob.Length < NonceSize + TagSize || Keys() is not { } keys)
        {
            throw Unavailable();
        }

        // fail closed: only the key whose id the row names is ever tried.
        var key = string.Equals(kekId, keys.PrimaryId, StringComparison.Ordinal) ? keys.Primary
            : keys.SecondaryId is not null && string.Equals(kekId, keys.SecondaryId, StringComparison.Ordinal) ? keys.Secondary
            : keys.PreviousId is not null && string.Equals(kekId, keys.PreviousId, StringComparison.Ordinal) ? keys.Previous
            : null;
        if (key is null)
        {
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
    }

    private static byte[] Aad(string normalizedRef) => Encoding.UTF8.GetBytes(AadPrefix + normalizedRef);

    private static InvalidOperationException Unavailable() => new(UnavailableMessage);

    private KeySet? Keys()
    {
        var now = _time.GetUtcNow();
        if (Volatile.Read(ref _keys) is { } cached && cached.ExpiresAt > now)
        {
            return cached;
        }

        if (!TryDerive(KekSecretRef, out var primary, out var primaryId))
        {
            // a missing or unusable primary key is never cached; the previous derivation is dropped (the key source changed).
            Volatile.Write(ref _keys, null);
            return null;
        }

        byte[]? secondary = null;
        string? secondaryId = null;
        if (TryDerive(SecondaryKekSecretRef, out var derived, out var derivedId) && !string.Equals(derivedId, primaryId, StringComparison.Ordinal))
        {
            secondary = derived;
            secondaryId = derivedId;
        }

        byte[]? previous = null;
        string? previousId = null;
        if (TryDerive(PreviousKekSecretRef, out var derivedPrevious, out var derivedPreviousId) &&
            !string.Equals(derivedPreviousId, primaryId, StringComparison.Ordinal))
        {
            previous = derivedPrevious;
            previousId = derivedPreviousId;
        }

        var keys = new KeySet(primary, primaryId, secondary, secondaryId, previous, previousId, now + KeyCacheTtl);
        Volatile.Write(ref _keys, keys);
        return keys;
    }

    private bool TryDerive(string secretRef, out byte[] key, out string kekId)
    {
        key = [];
        kekId = string.Empty;
        byte[]? kek = null;
        try
        {
            kek = _kekSource.GetSecretBytes(secretRef);
            if (kek is null || kek.Length < MinKekBytes)
            {
                return false;
            }

            key = HKDF.DeriveKey(HashAlgorithmName.SHA256, kek, 32, salt: [], info: HkdfInfo);
            kekId = Convert.ToHexStringLower(SHA256.HashData(key))[..16];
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
