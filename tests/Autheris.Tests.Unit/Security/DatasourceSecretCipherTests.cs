namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Infrastructure.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DatasourceSecretCipherTests
{
    private static readonly byte[] Plain = Encoding.UTF8.GetBytes("cipher-plaintext");

    private sealed class FixedKek(string? value) : IKeyVaultSecretProvider
    {
        public void SetSecret(string secretRef, byte[] secretBytes) => throw new NotSupportedException();

        public byte[] GetSecretBytes(string secretRef) =>
            value is null ? throw new InvalidOperationException("missing") : Encoding.UTF8.GetBytes(value);
    }

    private static DatasourceSecretCipher Cipher(string? kek = "0123456789abcdef0123456789abcdef-aaaa") => new(new FixedKek(kek));

    [Fact]
    public void EncryptDecrypt_Roundtrip_ReturnsPlaintext()
    {
        var cipher = Cipher();
        var blob = cipher.Encrypt("datasource:a:b", Plain);

        cipher.Decrypt("datasource:a:b", cipher.KekId!, blob).ShouldBe(Plain);
        blob.Length.ShouldBe(28 + Plain.Length);
    }

    [Fact]
    public void Encrypt_UsesFreshNoncePerCall()
    {
        var cipher = Cipher();

        cipher.Encrypt("datasource:a:b", Plain).Take(12).ShouldNotBe(cipher.Encrypt("datasource:a:b", Plain).Take(12));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(28)]
    public void Decrypt_TamperedNonceTagOrCiphertext_Throws(int index)
    {
        var cipher = Cipher();
        var blob = cipher.Encrypt("datasource:a:b", Plain);
        blob[index] ^= 0x80;

        Should.Throw<InvalidOperationException>(() => cipher.Decrypt("datasource:a:b", cipher.KekId!, blob));
    }

    [Fact]
    public void Decrypt_DifferentAad_Throws()
    {
        var cipher = Cipher();
        var blob = cipher.Encrypt("datasource:a:b", Plain);

        Should.Throw<InvalidOperationException>(() => cipher.Decrypt("datasource:a:c", cipher.KekId!, blob));
    }

    [Fact]
    public void KekId_IsStableAndDiffersBetweenKeks()
    {
        Cipher().KekId.ShouldBe(Cipher().KekId);
        Cipher().KekId.ShouldNotBe(Cipher("fedcba9876543210fedcba9876543210-bbbb").KekId);
        Cipher().KekId!.Length.ShouldBe(16);
    }

    [Fact]
    public void MissingOrShortKek_IsUnavailableAndEncryptThrows()
    {
        foreach (var kek in new[] { null, "short" })
        {
            var cipher = Cipher(kek);
            cipher.IsAvailable.ShouldBeFalse();
            cipher.KekId.ShouldBeNull();
            Should.Throw<InvalidOperationException>(() => cipher.Encrypt("datasource:a:b", Plain));
        }
    }
}
