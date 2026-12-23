using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using System.Xml.Linq;

namespace Autheris.Api.Security;

/// <summary>
/// Start-time check of a certificate-encrypted Data Protection key ring. Data Protection finds the decryption certificate by the thumbprint of
/// the certificate embedded in each key file and silently skips keys it cannot unwrap (it then creates a new default key, and every value sealed
/// with the old keys becomes unreadable). This check reads every encrypted key (expired ones too, because long-lived sealed values still need them) and:
/// <list type="bullet">
/// <item>accepts it when a configured certificate has the embedded thumbprint;</item>
/// <item>adds an alias (the embedded certificate joined to the configured private key) when a configured certificate has the same RSA public key
/// under a new thumbprint, so a renewal that keeps the key (cert-manager <c>rotationPolicy: Never</c>) stays transparent;</item>
/// <item>fails the start otherwise for a non-expired key, naming the key ids and the missing certificate thumbprints only; an expired key
/// that no configured certificate can open does not stop the start.</item>
/// </list>
/// </summary>
public static class DataProtectionKeyRingCertificateCheck
{
    private const int MaxListedKeys = 5;
    private const long MaxKeyFileBytes = 1024 * 1024;

    /// <summary>
    /// Verifies the key files in <paramref name="directory"/> against <paramref name="configured"/> (current and decryption certificates, each
    /// with its private key) and returns the alias certificates Data Protection needs as additional decryption certificates. Throws a
    /// <see cref="ValidationException"/> when a non-expired key cannot be decrypted or cannot be checked.
    /// </summary>
    public static IReadOnlyList<X509Certificate2> Verify(string directory, IReadOnlyList<X509Certificate2> configured, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(directory);
        ArgumentNullException.ThrowIfNull(configured);
        if (!Directory.Exists(directory))
        {
            return [];
        }

        var aliases = new Dictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase);
        var missing = new List<string>();
        var unreadable = new List<string>();
        foreach (var file in Directory.EnumerateFiles(directory, "key-*.xml").Order(StringComparer.Ordinal))
        {
            var name = System.IO.Path.GetFileName(file);
            if (!TryReadKey(file, now, out var key))
            {
                unreadable.Add(name);
                continue;
            }

            if (key is null)
            {
                continue;
            }

            if (!Resolve(key.Value, configured, aliases) && !key.Value.Expired)
            {
                missing.Add($"key {key.Value.Id} needs certificate {string.Join(" or ", key.Value.Certificates.Select(c => c.Thumbprint))}");
            }

            foreach (var embedded in key.Value.Certificates)
            {
                embedded.Dispose();
            }
        }

        if (missing.Count > 0 || unreadable.Count > 0)
        {
            foreach (var alias in aliases.Values)
            {
                alias.Dispose();
            }

            throw new ValidationException(FailureMessage(missing, unreadable));
        }

        return [.. aliases.Values];
    }

    private readonly record struct EncryptedKey(string Id, IReadOnlyList<X509Certificate2> Certificates, bool Expired);

    // true with a null key for a key that needs no check (not encrypted, or an expired key that cannot be examined); false when a non-expired key
    // file cannot be checked (fail closed).
    private static bool TryReadKey(string file, DateTimeOffset now, out EncryptedKey? key)
    {
        key = null;
        XDocument document;
        try
        {
            if (new FileInfo(file).Length > MaxKeyFileBytes)
            {
                return false;
            }

            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxKeyFileBytes };
            using var reader = XmlReader.Create(file, settings);
            document = XDocument.Load(reader);
        }
        catch (Exception ex) when (ex is XmlException or IOException or UnauthorizedAccessException)
        {
            return false;
        }

        var root = document.Root;
        var id = (string?)root?.Attribute("id");
        var expiration = root?.Element("expirationDate")?.Value;
        if (root is null || root.Name.LocalName != "key" || !Guid.TryParse(id, out var keyId) ||
            !DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiresAt))
        {
            return false;
        }

        // An expired key no longer seals new values but is still needed to open the long-lived ones sealed with it, so it is resolved too;
        // when no configured certificate can open it, the start continues (only values sealed with that key are affected).
        var expired = expiresAt <= now;
        var encryptedSecret = root.Descendants().FirstOrDefault(e => e.Name.LocalName == "encryptedSecret");
        if (encryptedSecret is null)
        {
            // a plaintext key (written before encryption was enabled) is readable without a certificate
            return true;
        }

        if (((string?)encryptedSecret.Attribute("decryptorType"))?.Contains("EncryptedXmlDecryptor", StringComparison.Ordinal) != true)
        {
            return expired;
        }

        var certificates = new List<X509Certificate2>();
        try
        {
            foreach (var element in encryptedSecret.Descendants().Where(e => e.Name.LocalName == "EncryptedKey")
                         .SelectMany(e => e.Descendants().Where(d => d.Name.LocalName == "X509Certificate")))
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(element.Value.Trim())));
            }
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            return expired;
        }

        if (certificates.Count == 0)
        {
            return expired;
        }

        key = new EncryptedKey(keyId.ToString("D"), certificates, expired);
        return true;
    }

    // true when a configured certificate decrypts the key, directly by thumbprint or through an alias with the same RSA public key
    private static bool Resolve(EncryptedKey key, IReadOnlyList<X509Certificate2> configured, Dictionary<string, X509Certificate2> aliases)
    {
        foreach (var embedded in key.Certificates)
        {
            if (configured.Any(c => c.HasPrivateKey && string.Equals(c.Thumbprint, embedded.Thumbprint, StringComparison.OrdinalIgnoreCase)) ||
                aliases.ContainsKey(embedded.Thumbprint))
            {
                return true;
            }

            var embeddedKey = embedded.GetPublicKey();
            foreach (var candidate in configured)
            {
                if (!candidate.HasPrivateKey || !candidate.GetPublicKey().AsSpan().SequenceEqual(embeddedKey))
                {
                    continue;
                }

                using var rsa = candidate.GetRSAPrivateKey();
                if (rsa is null)
                {
                    continue;
                }

                using var publicOnly = X509CertificateLoader.LoadCertificate(embedded.RawData);
                aliases[embedded.Thumbprint] = publicOnly.CopyWithPrivateKey(rsa);
                return true;
            }
        }

        return false;
    }

    private static string FailureMessage(List<string> missing, List<string> unreadable)
    {
        var parts = new List<string>(2);
        if (missing.Count > 0)
        {
            parts.Add(
                $"{missing.Count} non-expired key(s) cannot be decrypted with the configured certificates ({string.Join("; ", missing.Take(MaxListedKeys))}" +
                (missing.Count > MaxListedKeys ? "; ..." : string.Empty) + ")");
        }

        if (unreadable.Count > 0)
        {
            parts.Add(
                $"{unreadable.Count} key file(s) cannot be checked ({string.Join(", ", unreadable.Take(MaxListedKeys))}" +
                (unreadable.Count > MaxListedKeys ? ", ..." : string.Empty) + ")");
        }

        return "The Data Protection key ring (Gateway:DataProtection:KeyDirectory) does not match Gateway:DataProtection:Certificate: " +
            string.Join("; ", parts) + ". Starting would silently create a new key and make the values sealed with the old keys unreadable " +
            "(TOTP secrets, webhook URLs, list cursors, session cookies). List the previous certificate under " +
            "Gateway:DataProtection:DecryptionCertificates (Helm: gateway.dataProtection.previousCertificates); see the operations runbook " +
            "for a lost certificate.";
    }
}
