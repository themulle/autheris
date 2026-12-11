namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Autheris.Api.Extensions.DependencyInjection.StartupChecks;
using Autheris.Api.Security;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Shouldly;
using Xunit;

/// <summary>#1780: the persisted Data Protection key ring is encrypted at rest with an X.509 certificate; old certificates decrypt after a rotation.</summary>
public sealed class DataProtectionKeyEncryptionTests : IDisposable
{
    private const string PasswordRef = "dp-cert-password-ref";
    private const string Password = "pfx-password-value";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "autheris-dpenc-" + Guid.NewGuid().ToString("N"));

    public DataProtectionKeyEncryptionTests() => Directory.CreateDirectory(_root);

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

    private string WritePfx(string name)
    {
        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=" + name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var path = Path.Combine(_root, name + ".pfx");
        File.WriteAllBytes(path, cert.Export(X509ContentType.Pkcs12, Password));
        return path;
    }

    private (string Cert, string Key) WritePem(string name)
    {
        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=" + name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var certPath = Path.Combine(_root, name + ".crt");
        var keyPath = Path.Combine(_root, name + ".key");
        File.WriteAllText(certPath, cert.ExportCertificatePem());
        File.WriteAllText(keyPath, rsa.ExportPkcs8PrivateKeyPem());
        return (certPath, keyPath);
    }

    private static DataProtectionCertificateOptions Pfx(string path) => new() { Path = path, PasswordRef = PasswordRef };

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
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { [PasswordRef] = Password })
            .Build());
        services.AddAutherisDataProtection(options);
        return services.BuildServiceProvider();
    }

    private static string Seal(ServiceProvider provider) =>
        new DataProtectionProductCursorProtector(provider.GetRequiredService<IDataProtectionProvider>()).Protect("payload-1");

    private static bool TryOpen(ServiceProvider provider, string sealedValue) =>
        new DataProtectionProductCursorProtector(provider.GetRequiredService<IDataProtectionProvider>()).TryUnprotect(sealedValue, out _);

    private static void RunCheck(GatewayOptions options, string environment, ILogger? logger = null) =>
        GatewayStartupChecks.DataProtectionKeyRing(new StartupCheckContext(options, new TestHostEnvironment(environment), _ => null, logger));

    [Trait("Category", "Security")]
    [Fact]
    public void KeysOnDisk_AreEncrypted_WithoutPlaintextMasterKey()
    {
        var dir = Path.Combine(_root, "ring");
        using (var host = Host(Options(dir, Pfx(WritePfx("current")))))
        {
            Seal(host);
        }

        var files = Directory.GetFiles(dir, "*.xml");
        files.ShouldNotBeEmpty();
        foreach (var xml in files.Select(File.ReadAllText))
        {
            xml.ShouldContain("encryptedSecret");
            xml.ShouldNotContain("<masterKey");
            xml.ShouldNotContain("<value>");
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void PemCertificateWithSeparateKey_EncryptsAndSharesTheRing()
    {
        var dir = Path.Combine(_root, "pem");
        var (cert, key) = WritePem("pem");
        var certificate = new DataProtectionCertificateOptions { Path = cert, KeyPath = key };
        using var first = Host(Options(dir, certificate));
        using var second = Host(Options(dir, certificate));

        TryOpen(second, Seal(first)).ShouldBeTrue();
        File.ReadAllText(Directory.GetFiles(dir, "*.xml").Single()).ShouldNotContain("<masterKey");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void RotatedCertificate_OldKeysStillDecryptWithDecryptionCertificate()
    {
        var dir = Path.Combine(_root, "rotation");
        var oldCert = Pfx(WritePfx("old"));
        string sealedValue;
        using (var before = Host(Options(dir, oldCert)))
        {
            sealedValue = Seal(before);
        }

        using var after = Host(Options(dir, Pfx(WritePfx("new")), oldCert));

        TryOpen(after, sealedValue).ShouldBeTrue();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void KeysSealedWithUnknownCertificate_FailTheStart()
    {
        // #1819: a key ring none of the configured certificates can decrypt fails closed instead of silently starting a new key
        var dir = Path.Combine(_root, "unknown");
        using (var before = Host(Options(dir, Pfx(WritePfx("first")))))
        {
            Seal(before);
        }

        var ex = Should.Throw<ValidationException>(() => Host(Options(dir, Pfx(WritePfx("second")))));

        ex.Message.ShouldContain("Gateway:DataProtection:DecryptionCertificates");
        ex.Message.ShouldNotContain(_root);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void PersistedKeyRingWithoutCertificate_FailsClosedOutsideDevelopment(string environment)
    {
        var ex = Should.Throw<ValidationException>(() => RunCheck(Options(Path.Combine(_root, "plain"), null), environment));

        ex.Message.ShouldBe(DataProtectionKeyRing.UnencryptedKeyRingFailure);
        ex.InnerException.ShouldBeNull();
    }

    [Trait("Category", "Security")]
    [Fact]
    public void LegacyKeyDirectoryWithoutCertificate_FailsClosedOutsideDevelopment()
    {
        var options = new GatewayOptions
        {
            Authentication = new AuthenticationOptions
            {
                BasicAuth = new BasicAuthOptions
                {
                    Session = new BasicAuthSessionOptions { KeyDirectory = Path.Combine(_root, "legacy") },
                },
            },
        };

        Should.Throw<ValidationException>(() => RunCheck(options, "Production")).Message.ShouldBe(DataProtectionKeyRing.UnencryptedKeyRingFailure);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void PersistedKeyRingWithoutCertificate_OnlyWarnsInDevelopment()
    {
        var logger = new RecordingLogger();

        Should.NotThrow(() => RunCheck(Options(Path.Combine(_root, "dev"), null), "Development", logger));

        logger.Messages.ShouldContain(DataProtectionKeyRing.UnencryptedKeyRingWarning);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void PersistedKeyRingWithCertificate_StartsOutsideDevelopment() =>
        Should.NotThrow(() => RunCheck(Options(Path.Combine(_root, "ok"), new DataProtectionCertificateOptions { Path = "/certs/dp.pfx" }), "Production"));

    [Trait("Category", "Security")]
    [Fact]
    public void UnencryptedKeyRingFailure_NamesOnlyConfigurationKeys()
    {
        var dir = Path.Combine(_root, "secret-dir-name");

        var ex = Should.Throw<ValidationException>(() => RunCheck(Options(dir, null), "Production"));

        ex.Message.ShouldNotContain(dir);
        ex.Message.ShouldContain("Gateway:DataProtection:Certificate:Path");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void CertificateLoadFailures_LeakNoPathOrSecret()
    {
        var missing = Path.Combine(_root, "missing-secret-file.pfx");
        var garbage = Path.Combine(_root, "garbage-secret-file.pfx");
        File.WriteAllText(garbage, "not a certificate");
        var pfx = WritePfx("wrongpw");

        var cases = new[]
        {
            new DataProtectionCertificateOptions { Path = missing },
            new DataProtectionCertificateOptions { Path = garbage, PasswordRef = PasswordRef },
            new DataProtectionCertificateOptions { Path = pfx, PasswordRef = "unresolvable-password-ref" },
            new DataProtectionCertificateOptions { Path = pfx },
        };

        foreach (var certificate in cases)
        {
            var ex = Should.Throw<ValidationException>(() => Host(Options(Path.Combine(_root, "fail"), certificate)));

            ex.InnerException.ShouldBeNull();
            ex.Message.ShouldStartWith("Gateway:DataProtection:Certificate");
            ex.Message.ShouldNotContain(_root);
            ex.Message.ShouldNotContain("secret-file");
            ex.Message.ShouldNotContain("unresolvable-password-ref");
            ex.Message.ShouldNotContain(Password);
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void DecryptionCertificateFailure_NamesTheEntryIndexOnly()
    {
        var old = new DataProtectionCertificateOptions { Path = Path.Combine(_root, "gone.pfx"), PasswordRef = PasswordRef };

        var ex = Should.Throw<ValidationException>(() => Host(Options(Path.Combine(_root, "idx"), Pfx(WritePfx("cur")), old)));

        ex.Message.ShouldStartWith("Gateway:DataProtection:DecryptionCertificates:0");
        ex.Message.ShouldNotContain(_root);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void CertificateWithoutPrivateKey_FailsClosed()
    {
        var (cert, _) = WritePem("public-only");

        var ex = Should.Throw<ValidationException>(() => Host(Options(Path.Combine(_root, "pub"), new DataProtectionCertificateOptions { Path = cert })));

        ex.Message.ShouldStartWith("Gateway:DataProtection:Certificate");
        ex.Message.ShouldNotContain(_root);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void NonRsaCertificate_FailsClosed()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=ec", ecdsa, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var path = Path.Combine(_root, "ec.pfx");
        File.WriteAllBytes(path, cert.Export(X509ContentType.Pkcs12, Password));

        Should.Throw<ValidationException>(() => Host(Options(Path.Combine(_root, "ec"), Pfx(path))))
            .Message.ShouldStartWith("Gateway:DataProtection:Certificate");
    }

    private sealed class RecordingLogger : ILogger
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }
}
