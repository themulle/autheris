using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Application.Security.Signing;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Security;
using Azure.Security.KeyVault.Keys.Cryptography;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security.Signing;

/// <summary>
/// Key custody (#1862): the anchor and grant-record signers sign through <see cref="IAsymmetricSigner"/>; the Key Vault signer sends only
/// the digest to the vault and verifies locally with the public key.
/// </summary>
public sealed class KeyCustodySignerTests
{
    private const string VersionedRef = "https://contoso.vault.azure.net/keys/audit-anchor/0123456789abcdef0123456789abcdef";

    /// <summary>A Key Vault signer whose "remote" sign operation is a local key: the test sees exactly what the vault receives.</summary>
    private static (AzureKeyVaultAsymmetricSigner Signer, List<(SignatureAlgorithm Alg, byte[] Digest)> Calls) RemoteSigner(AsymmetricAlgorithm vaultKey, Func<byte[], byte[]>? tamper = null)
    {
        var calls = new List<(SignatureAlgorithm, byte[])>();
        AsymmetricAlgorithm publicKey = vaultKey switch
        {
            ECDsa e => PublicOf(e),
            RSA r => PublicOf(r),
            _ => throw new ArgumentException("unsupported"),
        };
        var signer = new AzureKeyVaultAsymmetricSigner(VersionedRef, publicKey, (alg, digest) =>
        {
            calls.Add((alg, digest));
            var sig = vaultKey switch
            {
                ECDsa e => e.SignHash(digest),
                RSA r => r.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                _ => throw new InvalidOperationException(),
            };
            return tamper is null ? sig : tamper(sig);
        });
        return (signer, calls);
    }

    private static ECDsa PublicOf(ECDsa key)
    {
        var pub = ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
        return pub;
    }

    private static RSA PublicOf(RSA key)
    {
        var pub = RSA.Create();
        pub.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo(), out _);
        return pub;
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("https://contoso.vault.azure.net/keys/anchor")]
    [InlineData("https://contoso.vault.azure.net/keys/anchor/")]
    [InlineData("https://evil.example.com/keys/anchor/0123456789abcdef0123456789abcdef")]
    [InlineData("https://contoso.vault.azure.net.evil.example/keys/anchor/0123456789abcdef0123456789abcdef")]
    [InlineData("http://contoso.vault.azure.net/keys/anchor/0123456789abcdef0123456789abcdef")]
    public void Unversioned_or_foreign_host_reference_is_rejected(string reference)
    {
        Should.Throw<InvalidOperationException>(() => AzureKeyVaultAsymmetricSigner.ParseKeyReference(reference));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("https://contoso.vault.azure.net/keys/anchor/0123456789abcdef0123456789abcdef", true)]
    [InlineData("https://contoso-hsm.managedhsm.azure.net/keys/anchor/0123456789abcdef0123456789abcdef", true)]
    [InlineData("https://contoso.vault.azure.net/secrets/anchor-pem", false)]
    [InlineData("file:/run/secrets/anchor.pem", false)]
    [InlineData("audit-anchor-key", false)]
    public void Key_references_are_told_apart_from_secret_references(string reference, bool isKey)
    {
        AzureKeyVaultAsymmetricSigner.IsKeyReference(reference).ShouldBe(isKey);
        if (isKey)
        {
            AzureKeyVaultAsymmetricSigner.ParseKeyReference(reference).Version.ShouldNotBeNullOrWhiteSpace();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Signs_digest_remotely_and_verifies_locally()
    {
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signer, calls) = RemoteSigner(vaultKey);
        var data = Encoding.UTF8.GetBytes("anchor-ext-v1|42|hash|2026-12-17T00:00:00.0000000Z|sig");

        var signature = signer.SignData(data);

        calls.Count.ShouldBe(1);
        calls[0].Alg.ShouldBe(SignatureAlgorithm.ES256);
        calls[0].Digest.ShouldBe(SHA256.HashData(data));
        signer.Algorithm.ShouldBe(AsymmetricSignatureAlgorithm.Es256);
        signer.VerifyData(data, signature).ShouldBeTrue();
        signer.VerifyData(Encoding.UTF8.GetBytes("other"), signature).ShouldBeFalse();
        vaultKey.VerifyData(data, signature, HashAlgorithmName.SHA256).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Rsa_vault_keys_sign_with_pss()
    {
        using var vaultKey = RSA.Create(2048);
        var (signer, calls) = RemoteSigner(vaultKey);
        var data = "payload"u8.ToArray();

        var signature = signer.SignData(data);

        calls[0].Alg.ShouldBe(SignatureAlgorithm.PS256);
        signer.VerifyData(data, signature).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_remote_signature_that_does_not_verify_is_never_returned()
    {
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signer, _) = RemoteSigner(vaultKey, sig => { sig[0] ^= 0xFF; return sig; });

        Should.Throw<CryptographicException>(() => signer.SignData("x"u8));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Verification_never_throws_on_malformed_signatures()
    {
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (signer, _) = RemoteSigner(vaultKey);

        signer.VerifyData("x"u8, ReadOnlySpan<byte>.Empty).ShouldBeFalse();
        signer.VerifyData("x"u8, new byte[] { 1, 2, 3 }).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Weak_vault_keys_are_rejected()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Should.Throw<InvalidOperationException>(() => new AzureKeyVaultAsymmetricSigner(VersionedRef, PublicOf(p384), (_, d) => d));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Remote_signer_anchor_verifies_and_tamper_fails()
    {
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (remote, _) = RemoteSigner(vaultKey);
        var anchorSigner = new AsymmetricAuditAnchorSigner(remote);
        var payload = "anchor-ext-v1|7|hash-7|2026-12-17T00:00:00.0000000Z|hmac"u8.ToArray();

        var signature = anchorSigner.Sign(payload);

        anchorSigner.Verify(payload, signature).ShouldBeTrue();
        anchorSigner.Verify("anchor-ext-v1|8|hash-7|2026-12-17T00:00:00.0000000Z|hmac"u8, signature).ShouldBeFalse();
        anchorSigner.Verify(payload, "not-hex").ShouldBeFalse();
        anchorSigner.Verify(payload, string.Empty).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Key_vault_anchor_reference_loads_no_secret_bytes()
    {
        var secrets = new ThrowingSecretProvider();
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string? requested = null;

        var signer = AuditChainAnchorStoreFactory.CreateSigner(
            new AuditOptions { ChainAnchorSignerKeyVaultRef = VersionedRef },
            secrets,
            r => { requested = r; return RemoteSigner(vaultKey).Signer; });

        requested.ShouldBe(VersionedRef);
        signer.ShouldBeOfType<AsymmetricAuditAnchorSigner>().Signer.ShouldBeOfType<AzureKeyVaultAsymmetricSigner>();
        secrets.Calls.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Unversioned_key_vault_anchor_reference_fails_at_startup()
    {
        Should.Throw<InvalidOperationException>(() => AuditChainAnchorStoreFactory.CreateSigner(
            new AuditOptions { ChainAnchorSignerKeyVaultRef = "https://contoso.vault.azure.net/keys/audit-anchor" },
            new ThrowingSecretProvider(),
            _ => throw new InvalidOperationException("factory must not be reached")));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Pem_anchor_signer_still_round_trips()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signer = new AsymmetricAuditAnchorSigner(Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()));
        var verifyOnly = new AsymmetricAuditAnchorSigner(null, Encoding.UTF8.GetBytes(key.ExportSubjectPublicKeyInfoPem()));

        var signature = signer.Sign("data"u8);

        verifyOnly.Verify("data"u8, signature).ShouldBeTrue();
        Should.Throw<InvalidOperationException>(() => verifyOnly.Sign("data"u8));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Remote_signer_signatures_verify_and_rotate()
    {
        using var oldKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var vaultKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var oldSigner = EcdsaGrantRecordSigner.FromPem(oldKey.ExportPkcs8PrivateKeyPem(), "grant-2026-01");
        var oldRecord = oldSigner.Sign("record-1"u8);

        using var rotated = EcdsaGrantRecordSigner.FromSigner(
            RemoteSigner(vaultKey).Signer, "grant-2026-12",
            new Dictionary<string, string> { ["grant-2026-01"] = oldKey.ExportSubjectPublicKeyInfoPem() });
        var newRecord = rotated.Sign("record-2"u8);

        newRecord.KeyId.ShouldBe("grant-2026-12");
        rotated.Verify("record-2"u8, newRecord.Signature, newRecord.KeyId).ShouldBeTrue();
        rotated.Verify("record-1"u8, oldRecord.Signature, oldRecord.KeyId).ShouldBeTrue();
        rotated.Verify("record-2"u8, newRecord.Signature, "grant-unknown").ShouldBeFalse();
        rotated.Verify("record-2"u8, newRecord.Signature, oldRecord.KeyId).ShouldBeFalse();
        rotated.Verify("record-X"u8, newRecord.Signature, newRecord.KeyId).ShouldBeFalse();
        rotated.GetPublicKeys().Select(k => k.Kid).ShouldBe(["grant-2026-12", "grant-2026-01"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Grant_signer_rejects_a_non_es256_remote_key()
    {
        using var rsa = RSA.Create(2048);
        Should.Throw<InvalidOperationException>(() => EcdsaGrantRecordSigner.FromSigner(RemoteSigner(rsa).Signer));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Pem_signer_defaults_its_key_id_to_the_public_key_fingerprint()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var signer = PemAsymmetricSigner.FromPem(key.ExportPkcs8PrivateKeyPem());

        signer.KeyId.ShouldBe(Convert.ToHexStringLower(SHA256.HashData(key.ExportSubjectPublicKeyInfo()))[..16]);
        signer.CanSign.ShouldBeTrue();
        signer.VerifyData("d"u8, signer.SignData("d"u8)).ShouldBeTrue();
    }

    private sealed class ThrowingSecretProvider : Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider
    {
        public int Calls { get; private set; }

        public byte[] GetSecretBytes(string secretRef)
        {
            Calls++;
            throw new InvalidOperationException("no secret bytes may be loaded in Key Vault mode");
        }
    }
}
