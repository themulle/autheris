namespace Autheris.Domain.Options;

using System.Collections.Generic;

/// <summary>
/// Location of the ASP.NET Core Data Protection key ring (<c>Gateway:DataProtection</c>). The key ring protects the opaque product list
/// cursors, the stored notification webhook URLs, the TOTP secrets at rest and the BasicAuth session cookie.
/// </summary>
public sealed class DataProtectionKeyRingOptions
{
    public const string SectionName = "Gateway:DataProtection";

    /// <summary>
    /// Directory of the persisted Data Protection key ring, independent of BasicAuth. Every replica must use the same shared directory, so that
    /// protected values survive a restart and are readable on every replica. When unset, the keys are per process and a startup warning is logged
    /// outside Development; with HighAvailability:Replicas above 1 or MultiNodeClusterMode the start fails instead. The older
    /// Authentication:BasicAuth:Session:KeyDirectory is still honoured; when both are set they must name the same
    /// directory, otherwise the start is aborted. Outside Development a persisted key ring also requires Gateway:DataProtection:Certificate.
    /// </summary>
    public string? KeyDirectory { get; init; }

    /// <summary>
    /// X.509 certificate (RSA, with private key) that encrypts the persisted keys at rest. Required outside Development whenever a key
    /// directory is configured: the start fails without it. Ignored without a key directory.
    /// </summary>
    public DataProtectionCertificateOptions Certificate { get; init; } = new();

    /// <summary>
    /// Previous key encryption certificates, used only to decrypt keys written before a certificate rotation. Keep an old certificate listed
    /// for as long as the key files it encrypted remain in the key directory (keys stop sealing after 90 days by default, but long-lived values still need them).
    /// </summary>
    public IReadOnlyList<DataProtectionCertificateOptions> DecryptionCertificates { get; init; } = [];
}

/// <summary>One key encryption certificate of the Data Protection key ring (<c>Gateway:DataProtection:Certificate</c>).</summary>
public sealed class DataProtectionCertificateOptions
{
    /// <summary>
    /// File path of the certificate: a PEM certificate (private key in the same file or in KeyPath) or a PKCS#12 (.pfx/.p12) file
    /// with the private key. The key must be RSA.
    /// </summary>
    public string? Path { get; init; }

    /// <summary>File path of the PEM private key when it is not part of the certificate file (for example tls.key of a Kubernetes TLS Secret).</summary>
    public string? KeyPath { get; init; }

    /// <summary>
    /// Secret reference of the password of a PKCS#12 file or an encrypted PEM key (file:/run/secrets/..., a Key Vault reference or a
    /// configuration/environment alias); never the password itself. Leave empty for an unprotected key.
    /// </summary>
    public string? PasswordRef { get; init; }
}
