using System.Security.Cryptography;
using Autheris.Application.Security.Signing;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// <see cref="IAsymmetricSigner"/> backed by an Azure Key Vault or Managed HSM key. The SHA-256 digest is computed locally and only the
/// digest is sent to the Key Vault <c>sign</c> operation, so the private key never enters the process. The public key is read once at
/// construction (<c>get</c> permission) and verification runs locally. Only versioned key identifiers are accepted, so a new key version
/// in the vault never changes the signing key silently; rotation is an explicit configuration change.
/// </summary>
public sealed class AzureKeyVaultAsymmetricSigner : IAsymmetricSigner, IDisposable
{
    private static readonly string[] AllowedHostSuffixes =
    [
        ".vault.azure.net", ".managedhsm.azure.net",
        ".vault.azure.cn", ".managedhsm.azure.cn",
        ".vault.usgovcloudapi.net", ".managedhsm.usgovcloudapi.net",
    ];

    private readonly AsymmetricAlgorithm _publicKey;
    private readonly Func<SignatureAlgorithm, byte[], byte[]> _remoteSign;
    private readonly byte[] _publicKeyInfo;
    private readonly object _gate = new();

    internal AzureKeyVaultAsymmetricSigner(string keyId, AsymmetricAlgorithm publicKey, Func<SignatureAlgorithm, byte[], byte[]> remoteSign)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        _publicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
        _remoteSign = remoteSign ?? throw new ArgumentNullException(nameof(remoteSign));
        switch (publicKey)
        {
            case ECDsa { KeySize: 256 } ec:
                Algorithm = AsymmetricSignatureAlgorithm.Es256;
                _publicKeyInfo = ec.ExportSubjectPublicKeyInfo();
                break;
            case RSA { KeySize: >= 2048 } rsa:
                Algorithm = AsymmetricSignatureAlgorithm.Ps256;
                _publicKeyInfo = rsa.ExportSubjectPublicKeyInfo();
                break;
            default:
                throw new InvalidOperationException("The Key Vault signing key must be an EC P-256 or an RSA (2048 bit or larger) key.");
        }

        KeyId = keyId;
    }

    public string KeyId { get; }

    public AsymmetricSignatureAlgorithm Algorithm { get; }

    public bool CanSign => true;

    /// <summary>True when <paramref name="reference"/> names a Key Vault key (<c>https://host/keys/...</c>) rather than a secret.</summary>
    public static bool IsKeyReference(string? reference) =>
        Uri.TryCreate(reference, UriKind.Absolute, out var uri) &&
        string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
        uri.Segments.Length > 1 &&
        string.Equals(uri.Segments[1].TrimEnd('/'), "keys", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Validates a Key Vault key reference: HTTPS, a Key Vault or Managed HSM host of a public or sovereign Azure cloud, and a key
    /// name plus version (<c>https://&lt;vault&gt;.vault.azure.net/keys/&lt;name&gt;/&lt;version&gt;</c>). Throws otherwise (fail closed).
    /// </summary>
    public static KeyVaultKeyIdentifier ParseKeyReference(string reference)
    {
        if (!IsKeyReference(reference) || !Uri.TryCreate(reference, UriKind.Absolute, out var uri) || !string.IsNullOrEmpty(uri.Query) ||
            !AllowedHostSuffixes.Any(s => uri.Host.EndsWith(s, StringComparison.OrdinalIgnoreCase)) ||
            !KeyVaultKeyIdentifier.TryCreate(uri, out var id) || string.IsNullOrWhiteSpace(id.Version))
        {
            throw new InvalidOperationException(
                "Security critical: a Key Vault signing key reference must be a versioned key identifier " +
                "(https://<vault>.vault.azure.net/keys/<name>/<version> or a Managed HSM key) on an Azure Key Vault host.");
        }

        return id;
    }

    /// <summary>
    /// Connects to the key named by <paramref name="reference"/> with <paramref name="credential"/> (default:
    /// <see cref="DefaultAzureCredential"/>: workload identity, managed identity or environment credentials) and reads its public key.
    /// </summary>
    public static AzureKeyVaultAsymmetricSigner Create(string reference, TokenCredential? credential = null)
    {
        var id = ParseKeyReference(reference);
        credential ??= new DefaultAzureCredential(new DefaultAzureCredentialOptions { ExcludeInteractiveBrowserCredential = true });
        KeyVaultKey key;
        try
        {
            key = new KeyClient(id.VaultUri, credential).GetKey(id.Name, id.Version).Value;
        }
        catch (Exception ex) when (ex is Azure.RequestFailedException or AuthenticationFailedException or CredentialUnavailableException)
        {
            throw new InvalidOperationException("Security critical: the Key Vault signing key could not be read.", ex);
        }

        AsymmetricAlgorithm publicKey = key.KeyType == KeyType.Ec || key.KeyType == KeyType.EcHsm
            ? key.Key.ToECDsa(includePrivateParameters: false)
            : key.KeyType == KeyType.Rsa || key.KeyType == KeyType.RsaHsm
                ? key.Key.ToRSA(includePrivateParameters: false)
                : throw new InvalidOperationException("The Key Vault signing key must be an EC or RSA key.");
        var crypto = new CryptographyClient(id.SourceId, credential);
        try
        {
            return new AzureKeyVaultAsymmetricSigner(id.SourceId.AbsoluteUri, publicKey, (alg, digest) => crypto.Sign(alg, digest).Signature);
        }
        catch
        {
            publicKey.Dispose();
            throw;
        }
    }

    public byte[] SignData(ReadOnlySpan<byte> data)
    {
        var digest = SHA256.HashData(data);
        byte[] signature;
        try
        {
            signature = _remoteSign(Algorithm == AsymmetricSignatureAlgorithm.Es256 ? SignatureAlgorithm.ES256 : SignatureAlgorithm.PS256, digest);
        }
        catch (Exception ex) when (ex is Azure.RequestFailedException or AuthenticationFailedException or CredentialUnavailableException or OperationCanceledException)
        {
            throw new CryptographicException("The Key Vault sign operation failed.", ex);
        }

        // A signature that does not verify with the key's public part is never handed out (fail closed).
        if (signature is not { Length: > 0 } || !VerifyData(data, signature))
        {
            throw new CryptographicException("The Key Vault sign operation returned an invalid signature.");
        }

        return signature;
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
                return _publicKey switch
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

    public void Dispose() => _publicKey.Dispose();
}
