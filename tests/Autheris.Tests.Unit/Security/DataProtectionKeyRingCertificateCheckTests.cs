namespace Autheris.Tests.Unit.Security;

using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Autheris.Api.Security;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// #1819: a key ring encrypted with a certificate that is no longer configured fails the start instead of silently starting a new key, and
/// a renewal that keeps the RSA key (cert-manager rotationPolicy: Never) keeps the old keys readable.
/// </summary>
public sealed class DataProtectionKeyRingCertificateCheckTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-dpcheck-" + Guid.NewGuid().ToString("N"));

    public DataProtectionKeyRingCertificateCheckTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // best effort cleanup of the temp key directories and certificates
        }
    }

    private static X509Certificate2 Issue(RSA rsa, string subject, int notBeforeDaysAgo) =>
        new CertificateRequest("CN=" + subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-notBeforeDaysAgo), DateTimeOffset.UtcNow.AddYears(1));

    // writes tls.crt/tls.key into a "Secret" directory, as a mounted kubernetes.io/tls Secret would
    private DataProtectionCertificateOptions WriteSecret(string secret, RSA rsa, X509Certificate2 certificate)
    {
        var directory = Path.Combine(_root, secret);
        Directory.CreateDirectory(directory);
        var certPath = Path.Combine(directory, "tls.crt");
        var keyPath = Path.Combine(directory, "tls.key");
        File.WriteAllText(certPath, certificate.ExportCertificatePem());
        File.WriteAllText(keyPath, rsa.ExportPkcs8PrivateKeyPem());
        return new DataProtectionCertificateOptions { Path = certPath, KeyPath = keyPath };
    }

    private static GatewayOptions Options(string directory, DataProtectionCertificateOptions? certificate, params DataProtectionCertificateOptions[] old) =>
        new()
        {
            DataProtection = new DataProtectionKeyRingOptions
            {
                KeyDirectory = directory,
                Certificate = certificate ?? new DataProtectionCertificateOptions(),
                DecryptionCertificates = old,
            },
        };

    private static ServiceProvider Host(GatewayOptions options)
    {
        var services = new ServiceCollection();
        services.AddAutherisDataProtection(options);
        return services.BuildServiceProvider();
    }

    private static string Seal(ServiceProvider provider) =>
        new DataProtectionProductCursorProtector(provider.GetRequiredService<IDataProtectionProvider>()).Protect("payload-1");

    private static bool TryOpen(ServiceProvider provider, string sealedValue) =>
        new DataProtectionProductCursorProtector(provider.GetRequiredService<IDataProtectionProvider>()).TryUnprotect(sealedValue, out _);

    private (string Directory, X509Certificate2 Certificate) SealedRing(string name)
    {
        var dir = Path.Combine(_root, name);
        using var rsa = RSA.Create(2048);
        var certificate = Issue(rsa, name, 1);
        using var host = Host(Options(dir, WriteSecret(name + "-secret", rsa, certificate)));
        Seal(host);
        return (dir, certificate);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void InPlaceRenewalWithSameKey_KeepsOldValuesReadable()
    {
        var dir = Path.Combine(_root, "renewal");
        using var rsa = RSA.Create(2048);
        using var original = Issue(rsa, "dp", 10);
        string sealedValue;
        using (var before = Host(Options(dir, WriteSecret("secret", rsa, original))))
        {
            sealedValue = Seal(before);
        }

        // the renewal rewrites the same Secret: same RSA key, new certificate (new thumbprint)
        using var renewed = Issue(rsa, "dp", 1);
        renewed.Thumbprint.ShouldNotBe(original.Thumbprint);
        using var after = Host(Options(dir, WriteSecret("secret", rsa, renewed)));

        TryOpen(after, sealedValue).ShouldBeTrue();
        Directory.GetFiles(dir, "key-*.xml").Length.ShouldBe(1);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void KeyRingWithKeyOfUnknownCertificate_FailsClosed_NamingTheThumbprint()
    {
        var (dir, old) = SealedRing("rotated");
        using var rsa = RSA.Create(2048);
        using var replacement = Issue(rsa, "rotated", 0);

        var ex = Should.Throw<ValidationException>(() => Host(Options(dir, WriteSecret("rotated-secret", rsa, replacement))));

        ex.Message.ShouldContain(old.Thumbprint);
        ex.Message.ShouldContain(Path.GetFileNameWithoutExtension(Directory.GetFiles(dir, "key-*.xml").Single())["key-".Length..]);
        ex.Message.ShouldContain("Gateway:DataProtection:DecryptionCertificates");
        Directory.GetFiles(dir, "key-*.xml").Length.ShouldBe(1, "no new key is created");
        old.Dispose();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void EmbeddedCertificateWithoutConfiguredKey_IsNotTrusted()
    {
        var (dir, old) = SealedRing("embedded");
        using var other = RSA.Create(2048);
        using var configured = Issue(other, "other", 0);

        // the key file carries the old certificate (public part only); that alone never makes the key decryptable
        Should.Throw<ValidationException>(() => DataProtectionKeyRingCertificateCheck.Verify(dir, [configured], DateTimeOffset.UtcNow))
            .Message.ShouldContain(old.Thumbprint);
        using var publicOnly = X509CertificateLoader.LoadCertificate(old.RawData);
        Should.Throw<ValidationException>(() => DataProtectionKeyRingCertificateCheck.Verify(dir, [publicOnly], DateTimeOffset.UtcNow));
        old.Dispose();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void PreviousCertificateListed_StartsAndOpensOldValues()
    {
        var dir = Path.Combine(_root, "previous");
        using var oldKey = RSA.Create(2048);
        using var oldCert = Issue(oldKey, "old", 1);
        var previous = WriteSecret("old-secret", oldKey, oldCert);
        string sealedValue;
        using (var before = Host(Options(dir, previous)))
        {
            sealedValue = Seal(before);
        }

        using var newKey = RSA.Create(2048);
        using var newCert = Issue(newKey, "new", 0);
        using var after = Host(Options(dir, WriteSecret("new-secret", newKey, newCert), previous));

        TryOpen(after, sealedValue).ShouldBeTrue();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void ExpiredKeysOfUnknownCertificate_AreIgnored()
    {
        var (dir, old) = SealedRing("expired");
        using var rsa = RSA.Create(2048);
        using var other = Issue(rsa, "other", 0);

        DataProtectionKeyRingCertificateCheck.Verify(dir, [other], DateTimeOffset.UtcNow.AddYears(1)).ShouldBeEmpty();
        old.Dispose();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void ExpiredKeyOfARenewedCertificateWithTheSameKey_GetsAnAlias_SoLongLivedValuesStayReadable()
    {
        var dir = Path.Combine(_root, "expired-renewal");
        using var rsa = RSA.Create(2048);
        using var original = Issue(rsa, "dp", 10);
        string sealedValue;
        using (var before = Host(Options(dir, WriteSecret("expired-renewal-secret", rsa, original))))
        {
            sealedValue = Seal(before);
        }

        // long after the key expired, the certificate is renewed with the same RSA key
        using var renewed = Issue(rsa, "dp", 0);
        var aliases = DataProtectionKeyRingCertificateCheck.Verify(dir, [renewed], DateTimeOffset.UtcNow.AddYears(1));

        aliases.Count.ShouldBe(1);
        aliases[0].Thumbprint.ShouldBe(original.Thumbprint);
        sealedValue.ShouldNotBeNull();
        foreach (var alias in aliases)
        {
            alias.Dispose();
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void PlaintextKeys_NeedNoCertificate()
    {
        var dir = Path.Combine(_root, "plaintext");
        using (var host = Host(Options(dir, null)))
        {
            Seal(host);
        }

        using var rsa = RSA.Create(2048);
        using var other = Issue(rsa, "other", 0);
        DataProtectionKeyRingCertificateCheck.Verify(dir, [other], DateTimeOffset.UtcNow).ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("not xml at all")]
    [InlineData("<key id=\"not-a-guid\"><expirationDate>2999-01-01T00:00:00Z</expirationDate></key>")]
    [InlineData("<?xml version=\"1.0\"?><!DOCTYPE key [<!ENTITY x \"y\">]><key>&x;</key>")]
    public void MalformedKeyFile_FailsClosed(string content)
    {
        var dir = Path.Combine(_root, "malformed");
        Directory.CreateDirectory(dir);
        var name = $"key-{Guid.NewGuid():D}.xml";
        File.WriteAllText(Path.Combine(dir, name), content);
        using var rsa = RSA.Create(2048);
        using var configured = Issue(rsa, "c", 0);

        Should.Throw<ValidationException>(() => DataProtectionKeyRingCertificateCheck.Verify(dir, [configured], DateTimeOffset.UtcNow))
            .Message.ShouldContain(name);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void EncryptedKeyWithoutEmbeddedCertificate_FailsClosed()
    {
        var (dir, old) = SealedRing("stripped");
        var file = Directory.GetFiles(dir, "key-*.xml").Single();
        var xml = File.ReadAllText(file);
        var start = xml.IndexOf("<X509Data>", StringComparison.Ordinal);
        var end = xml.IndexOf("</X509Data>", StringComparison.Ordinal) + "</X509Data>".Length;
        File.WriteAllText(file, xml[..start] + xml[end..]);
        using var rsa = RSA.Create(2048);
        using var configured = Issue(rsa, "c", 0);

        Should.Throw<ValidationException>(() => DataProtectionKeyRingCertificateCheck.Verify(dir, [configured], DateTimeOffset.UtcNow));
        old.Dispose();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void FailureMessage_LeaksNoPathOrExceptionDetail()
    {
        var (dir, old) = SealedRing("leak");
        File.WriteAllText(Path.Combine(dir, $"key-{Guid.NewGuid():D}.xml"), "<broken");
        using var rsa = RSA.Create(2048);
        using var configured = Issue(rsa, "c", 0);

        var ex = Should.Throw<ValidationException>(() => DataProtectionKeyRingCertificateCheck.Verify(dir, [configured], DateTimeOffset.UtcNow));

        ex.InnerException.ShouldBeNull();
        ex.Message.ShouldNotContain(_root);
        ex.Message.ShouldNotContain("Exception");
        ex.Message.ShouldNotContain("MII", Case.Sensitive);
        old.Dispose();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void MissingDirectory_HasNothingToCheck() =>
        DataProtectionKeyRingCertificateCheck.Verify(Path.Combine(_root, "absent"), [], DateTimeOffset.UtcNow).ShouldBeEmpty();
}
