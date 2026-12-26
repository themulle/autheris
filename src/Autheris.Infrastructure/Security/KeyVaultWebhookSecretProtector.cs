namespace Autheris.Infrastructure.Security;

using System;
using System.Threading;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Webhooks;

/// <summary>
/// AES-256-GCM protection of webhook secrets. The key is derived (SHA-256) from the operator-provisioned secret
/// <c>cdc-webhook-kek</c> (at least 32 bytes) resolved through <see cref="IKeyVaultSecretProvider"/>. Output format:
/// <c>enc:v2:base64(nonce[12] | tag[16] | ciphertext)</c>; AAD is <c>"{subscriptionId}"</c>. A value written before the single-domain
/// conversion (<c>enc:v1:</c>, AAD <c>"{former tenant}|{subscriptionId}"</c>) still decrypts with the stored legacy domain id; callers re-wrap
/// it with <see cref="IsLegacy"/> and <see cref="Protect"/>. Nothing is ever logged.
/// </summary>
public sealed class KeyVaultWebhookSecretProtector(IKeyVaultSecretProvider secrets, IGovernanceDomainIdentity? domain = null) : IWebhookSecretProtector
{
    // Derived once per process once available: the key provider is not asked per call after resolution, while a transient startup failure
    // does not permanently latch null. Rotation = provision a new KEK, restart and create the subscriptions again: a value carries no key id.
    private readonly object _keyGate = new();
    private byte[]? _key;

    public const string KekSecretRef = "cdc-webhook-kek";
    public const string Prefix = "enc:v2:";
    public const string LegacyPrefix = "enc:v1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MinKekBytes = 32;

    public bool IsAvailable => ResolveKey() is not null;

    /// <summary>True for a value written before the single-domain conversion; it should be re-wrapped with <see cref="Protect"/>.</summary>
    public bool IsLegacy(string? protectedValue) => protectedValue?.StartsWith(LegacyPrefix, StringComparison.Ordinal) == true;

    public string Protect(string subscriptionId, string secret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);
        ArgumentNullException.ThrowIfNull(secret);

        var key = (byte[]?)ResolveKey()?.Clone() ?? throw new WebhookSecretUnavailableException();
        var plaintext = Encoding.UTF8.GetBytes(secret);
        try
        {
            var blob = new byte[NonceSize + TagSize + plaintext.Length];
            var nonce = blob.AsSpan(0, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), Aad(subscriptionId));
            return Prefix + Convert.ToBase64String(blob);
        }
        catch (CryptographicException ex)
        {
            throw new WebhookSecretUnavailableException(ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public string Unprotect(string subscriptionId, string protectedValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);

        var legacy = IsLegacy(protectedValue);
        if (protectedValue is null || (!legacy && !protectedValue.StartsWith(Prefix, StringComparison.Ordinal)))
        {
            throw new WebhookSecretUnavailableException();
        }

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(protectedValue[(legacy ? LegacyPrefix.Length : Prefix.Length)..]);
        }
        catch (FormatException ex)
        {
            throw new WebhookSecretUnavailableException(ex);
        }

        if (blob.Length < NonceSize + TagSize)
        {
            throw new WebhookSecretUnavailableException();
        }

        var key = (byte[]?)ResolveKey()?.Clone() ?? throw new WebhookSecretUnavailableException();
        var plaintext = new byte[blob.Length - NonceSize - TagSize];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(blob.AsSpan(0, NonceSize), blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), plaintext,
                legacy ? LegacyAad((domain ?? DefaultGovernanceDomainIdentity.Instance).LegacyDomainId, subscriptionId) : Aad(subscriptionId));
            return Encoding.UTF8.GetString(plaintext);
        }
        catch (CryptographicException ex)
        {
            throw new WebhookSecretUnavailableException(ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private byte[]? ResolveKey()
    {
        var cached = Volatile.Read(ref _key);
        if (cached is not null)
        {
            return cached;
        }

        lock (_keyGate)
        {
            cached = _key;
            if (cached is not null)
            {
                return cached;
            }

            var derived = DeriveKey(secrets);
            if (derived is not null)
            {
                Volatile.Write(ref _key, derived);
            }

            return derived;
        }
    }

    private static byte[] Aad(string subscriptionId) => Encoding.UTF8.GetBytes(subscriptionId);

    private static byte[] LegacyAad(string legacyDomainId, string subscriptionId) => Encoding.UTF8.GetBytes($"{legacyDomainId}|{subscriptionId}");

    private static byte[]? DeriveKey(IKeyVaultSecretProvider secrets)
    {
        try
        {
            // The provider may hand out a shared cached array, so it is never wiped; only the derived copy is.
            var kek = secrets.GetSecretBytes(KekSecretRef);
            return kek is { Length: >= MinKekBytes } ? SHA256.HashData(kek) : null;
        }
        catch (Exception)
        {
            // Unresolvable key: unavailable (fail closed). The exception message may reference the secret name, so it is not surfaced.
            return null;
        }
    }
}
