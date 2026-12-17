namespace Autheris.Application.Security.Signing;

/// <summary>Signature algorithms an <see cref="IAsymmetricSigner"/> produces (JOSE names).</summary>
public enum AsymmetricSignatureAlgorithm
{
    /// <summary>ECDSA P-256 with SHA-256; the signature is the IEEE P1363 form (r || s).</summary>
    Es256,

    /// <summary>RSASSA-PSS with SHA-256 and MGF1-SHA-256.</summary>
    Ps256,
}

/// <summary>
/// Signs data with an asymmetric key and verifies signatures with its public key. The audit chain anchor signer and the grant-record
/// signer use it. Implementations either hold the key in process (<see cref="PemAsymmetricSigner"/>, the default) or call a key
/// management service whose private key never enters the process (Azure Key Vault / Managed HSM).
/// </summary>
public interface IAsymmetricSigner
{
    /// <summary>Stable identifier of the signing key (for a Key Vault key, its versioned key identifier).</summary>
    string KeyId { get; }

    /// <summary>The algorithm <see cref="SignData"/> uses.</summary>
    AsymmetricSignatureAlgorithm Algorithm { get; }

    /// <summary>True when <see cref="SignData"/> is available; a verify-only signer returns false.</summary>
    bool CanSign { get; }

    /// <summary>Signs <paramref name="data"/> (SHA-256). Throws when signing is unavailable or fails; never returns an empty signature.</summary>
    byte[] SignData(ReadOnlySpan<byte> data);

    /// <summary>Verifies <paramref name="signature"/> over <paramref name="data"/> with the public key. Never throws on malformed input.</summary>
    bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    /// <summary>The DER encoded SubjectPublicKeyInfo of the key.</summary>
    byte[] ExportSubjectPublicKeyInfo();
}
