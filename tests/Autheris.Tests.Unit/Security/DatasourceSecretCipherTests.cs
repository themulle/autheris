namespace Autheris.Tests.Unit.Security;

using System.Text;
using Autheris.Application.Common.Interfaces;
using Autheris.Infrastructure.Security;
using Microsoft.Extensions.Time.Testing;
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
        var blob = cipher.Encrypt("datasource:a:b", Plain, out _);

        cipher.Decrypt("datasource:a:b", cipher.KekId!, blob).ShouldBe(Plain);
        blob.Length.ShouldBe(28 + Plain.Length);
    }

    [Fact]
    public void Encrypt_UsesFreshNoncePerCall()
    {
        var cipher = Cipher();

        cipher.Encrypt("datasource:a:b", Plain, out _).Take(12).ShouldNotBe(cipher.Encrypt("datasource:a:b", Plain, out _).Take(12));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(28)]
    public void Decrypt_TamperedNonceTagOrCiphertext_Throws(int index)
    {
        var cipher = Cipher();
        var blob = cipher.Encrypt("datasource:a:b", Plain, out _);
        blob[index] ^= 0x80;

        Should.Throw<InvalidOperationException>(() => cipher.Decrypt("datasource:a:b", cipher.KekId!, blob));
    }

    [Fact]
    public void Decrypt_DifferentAad_Throws()
    {
        var cipher = Cipher();
        var blob = cipher.Encrypt("datasource:a:b", Plain, out _);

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
            Should.Throw<InvalidOperationException>(() => cipher.Encrypt("datasource:a:b", Plain, out _));
        }
    }

    private const string KeyA = "0123456789abcdef0123456789abcdef-aaaa";
    private const string KeyB = "fedcba9876543210fedcba9876543210-bbbb";

    [Fact]
    public void Decrypt_RowUnderTheSecondaryKey_UsesTheSecondary_AndIsNotUnderThePrimary()
    {
        var old = Cipher(KeyA);
        var blob = old.Encrypt("datasource:a:b", Plain, out _);
        var rotated = new DatasourceSecretCipher(new MutableKeks { Primary = KeyB, Secondary = KeyA });

        rotated.Decrypt("datasource:a:b", old.KekId!, blob).ShouldBe(Plain);
        rotated.KekId.ShouldBe(Cipher(KeyB).KekId);
        rotated.IsPrimary(old.KekId!).ShouldBeFalse();
        rotated.IsPrimary(rotated.KekId!).ShouldBeTrue();
    }

    [Fact]
    public void Decrypt_UnknownKeyId_FailsClosed_EvenWhenTheBlobWouldAuthenticate()
    {
        var old = Cipher(KeyA);
        var blob = old.Encrypt("datasource:a:b", Plain, out _);
        var other = new DatasourceSecretCipher(new MutableKeks { Primary = KeyB });

        Should.Throw<InvalidOperationException>(() => other.Decrypt("datasource:a:b", old.KekId!, blob)).Message
            .ShouldBe(DatasourceSecretCipher.UnavailableMessage);
        Should.Throw<InvalidOperationException>(() => other.Decrypt("datasource:a:b", "0000000000000000", blob));
        // the id selects the key; a row labelled with the primary id but encrypted under another key never authenticates
        Should.Throw<InvalidOperationException>(() => other.Decrypt("datasource:a:b", other.KekId!, blob));
    }

    [Fact]
    public void ShortSecondary_OrSecondaryEqualToPrimary_IsIgnored()
    {
        new DatasourceSecretCipher(new MutableKeks { Primary = KeyA, Secondary = "short" }).HasSecondary.ShouldBeFalse();
        new DatasourceSecretCipher(new MutableKeks { Primary = KeyA, Secondary = KeyA }).HasSecondary.ShouldBeFalse();
        new DatasourceSecretCipher(new MutableKeks { Primary = KeyA, Secondary = KeyB }).HasSecondary.ShouldBeTrue();
    }

    [Fact]
    public void ARotatedKeySource_IsPickedUpWithinTheCacheBound()
    {
        var keks = new MutableKeks { Primary = KeyA };
        var time = new FakeTimeProvider();
        var cipher = new DatasourceSecretCipher(keks, time);
        var idA = cipher.KekId;

        keks.Primary = KeyB;
        cipher.KekId.ShouldBe(idA);
        time.Advance(DatasourceSecretCipher.KeyCacheTtl + TimeSpan.FromSeconds(1));

        cipher.KekId.ShouldBe(Cipher(KeyB).KekId);
    }

    [Fact]
    public void ARemovedKey_IsNoLongerUsable_AfterTheCacheBound()
    {
        var keks = new MutableKeks { Primary = KeyA };
        var time = new FakeTimeProvider();
        var cipher = new DatasourceSecretCipher(keks, time);
        var blob = cipher.Encrypt("datasource:a:b", Plain, out _);
        var id = cipher.KekId!;

        keks.Primary = null;
        time.Advance(DatasourceSecretCipher.KeyCacheTtl + TimeSpan.FromSeconds(1));

        cipher.IsAvailable.ShouldBeFalse();
        Should.Throw<InvalidOperationException>(() => cipher.Decrypt("datasource:a:b", id, blob));
    }

    /// <summary>A key source whose primary and secondary key can change at runtime (a rotated mount or variable).</summary>
    private sealed class MutableKeks : IKeyVaultSecretProvider
    {
        public string? Primary { get; set; }

        public string? Secondary { get; set; }

        public void SetSecret(string secretRef, byte[] secretBytes) => throw new NotSupportedException();

        public byte[] GetSecretBytes(string secretRef)
        {
            var value = secretRef switch
            {
                DatasourceSecretCipher.KekSecretRef => Primary,
                DatasourceSecretCipher.SecondaryKekSecretRef => Secondary,
                _ => null
            };
            return value is null ? throw new InvalidOperationException("missing") : Encoding.UTF8.GetBytes(value);
        }
    }
}
