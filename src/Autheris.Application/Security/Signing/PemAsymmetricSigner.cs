namespace Autheris.Application.Security.Signing;

using System.Security.Cryptography;

/// <summary>
/// In-process <see cref="IAsymmetricSigner"/> over an ECDSA (SHA-256, reported as ES256) or RSA (PS256) key given as PEM. The private key lives in
/// process memory, so it shares the custody domain of the process; use a Key Vault key reference when it must not.
/// </summary>
public sealed class PemAsymmetricSigner : IAsymmetricSigner, IDisposable
{
    private readonly AsymmetricAlgorithm _key;
    private readonly byte[] _publicKeyInfo;
    private readonly object _gate = new();

    private PemAsymmetricSigner(AsymmetricAlgorithm key, bool canSign, string? keyId)
    {
        _key = key;
        CanSign = canSign;
        _publicKeyInfo = key switch
        {
            ECDsa e => e.ExportSubjectPublicKeyInfo(),
            RSA r => r.ExportSubjectPublicKeyInfo(),
            _ => throw new CryptographicException("Unsupported key type."),
        };
        Algorithm = key is ECDsa ? AsymmetricSignatureAlgorithm.Es256 : AsymmetricSignatureAlgorithm.Ps256;
        KeyId = string.IsNullOrWhiteSpace(keyId) ? Convert.ToHexStringLower(SHA256.HashData(_publicKeyInfo))[..16] : keyId.Trim();
    }

    public string KeyId { get; }

    public AsymmetricSignatureAlgorithm Algorithm { get; }

    public bool CanSign { get; }

    /// <summary>
    /// Builds a signer from a private key PEM (sign and verify) or, when <paramref name="privateKeyPem"/> is empty, from a public key PEM
    /// (verify only). <paramref name="keyId"/> defaults to the first 16 hex digits of the SHA-256 of the public key.
    /// </summary>
    public static PemAsymmetricSigner FromPem(string? privateKeyPem, string? publicKeyPem = null, string? keyId = null)
    {
        var canSign = !string.IsNullOrWhiteSpace(privateKeyPem);
        var pem = canSign ? privateKeyPem! : publicKeyPem;
        if (string.IsNullOrWhiteSpace(pem))
        {
            throw new ArgumentException("A private or a public key PEM is required.");
        }

        return new PemAsymmetricSigner(Import(pem, canSign), canSign, keyId);
    }

    private static AsymmetricAlgorithm Import(string pem, bool requirePrivate)
    {
        AsymmetricAlgorithm key = ECDsa.Create();
        try
        {
            ((ECDsa)key).ImportFromPem(pem);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            key.Dispose();
            key = RSA.Create();
            try
            {
                ((RSA)key).ImportFromPem(pem);
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        try
        {
            if (requirePrivate)
            {
                _ = key is ECDsa e ? e.ExportParameters(true).D : ((RSA)key).ExportParameters(true).D;
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public byte[] SignData(ReadOnlySpan<byte> data)
    {
        if (!CanSign)
        {
            throw new InvalidOperationException("This signer has no private key (verify-only).");
        }

        lock (_gate)
        {
            return _key switch
            {
                ECDsa e => e.SignData(data, HashAlgorithmName.SHA256),
                RSA r => r.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                _ => throw new CryptographicException("Unsupported key type."),
            };
        }
    }

    public bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.IsEmpty)
        {
            return false;
        }

        try
        {
            lock (_gate)
            {
                return _key switch
                {
                    ECDsa e => e.VerifyData(data, signature, HashAlgorithmName.SHA256),
                    RSA r => r.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                    _ => false,
                };
            }
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public byte[] ExportSubjectPublicKeyInfo() => (byte[])_publicKeyInfo.Clone();

    public void Dispose() => _key.Dispose();
}
