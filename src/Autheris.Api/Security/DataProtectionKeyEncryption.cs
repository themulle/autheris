using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Autheris.Domain.Options;

namespace Autheris.Api.Security;

/// <summary>
/// Loads the X.509 certificates that encrypt the persisted Data Protection key ring at rest. Every failure throws a fixed message naming
/// only the configuration key: no file path, password, secret reference or exception text, and no inner exception.
/// </summary>
public static class DataProtectionKeyEncryption
{
    public const string CertificateKey = "Gateway:DataProtection:Certificate";
    public const string DecryptionCertificatesKey = "Gateway:DataProtection:DecryptionCertificates";

    /// <summary>
    /// Loads one certificate with its RSA private key. <paramref name="resolveSecret"/> turns the PasswordRef into the password and throws when
    /// it cannot.
    /// </summary>
    public static X509Certificate2 Load(DataProtectionCertificateOptions certificate, string configurationKey, Func<string, string> resolveSecret)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(resolveSecret);

        var path = Normalize(certificate.Path)
            ?? throw new ValidationException($"{configurationKey}:Path is required.");
        var keyPath = Normalize(certificate.KeyPath);
        var password = ResolvePassword(Normalize(certificate.PasswordRef), configurationKey, resolveSecret);

        X509Certificate2? loaded = null;
        try
        {
            loaded = IsPem(path)
                ? password is null ? X509Certificate2.CreateFromPemFile(path, keyPath) : X509Certificate2.CreateFromEncryptedPemFile(path, password, keyPath)
                : X509CertificateLoader.LoadPkcs12FromFile(path, password, KeyStorageFlags);

            using var rsa = loaded.GetRSAPrivateKey();
            if (rsa is null)
            {
                throw new CryptographicException();
            }

            return loaded;
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            loaded?.Dispose();
            throw new ValidationException(
                $"{configurationKey} could not be loaded: Path must name a readable PEM or PKCS#12 certificate with an RSA private key " +
                "(KeyPath for a separate PEM key, PasswordRef for a password-protected file or key).");
        }
    }

    private static X509KeyStorageFlags KeyStorageFlags =>
        OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;

    private static string? ResolvePassword(string? secretReference, string configurationKey, Func<string, string> resolveSecret)
    {
        if (secretReference is null)
        {
            return null;
        }

        try
        {
            return resolveSecret(secretReference);
        }
        catch (Exception ex) when (ex is SecurityException or InvalidOperationException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            throw new ValidationException($"{configurationKey}:PasswordRef could not be resolved to a secret.");
        }
    }

    // a PEM file has a "-----BEGIN " label near its start (openssl may put attribute lines before it); anything else is treated as
    // PKCS#12 (DER). Unreadable files fall through to the loader's failure.
    private static bool IsPem(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            var head = new byte[4096];
            var read = stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
            return head.AsSpan(0, read).IndexOf("-----BEGIN "u8) >= 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static string? Normalize(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
