namespace Autheris.Tests.Unit.Telemetry;

using System;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Autheris.Domain.Options.Observability;
using Autheris.Infrastructure.Telemetry;
using Shouldly;
using Xunit;

public sealed class OtlpHttpClientFactoryTests
{
    [Fact]
    public void Create_OnlyClientCertificatePathConfigured_ThrowsInvalidOperationException()
    {
        var options = new TelemetryOptions
        {
            Otlp = new OtlpOptions
            {
                ClientCertificatePath = "/tmp/nonexistent-cert.pem",
                ClientKeyPath = null
            }
        };

        var factory = OtlpHttpClientFactory.Create(options);
        Should.Throw<InvalidOperationException>(() => factory());
    }

    [Fact]
    public void Create_OnlyClientKeyPathConfigured_ThrowsInvalidOperationException()
    {
        var options = new TelemetryOptions
        {
            Otlp = new OtlpOptions
            {
                ClientCertificatePath = "",
                ClientKeyPath = "/tmp/nonexistent-key.pem"
            }
        };

        var factory = OtlpHttpClientFactory.Create(options);
        Should.Throw<InvalidOperationException>(() => factory());
    }

    [Fact]
    public void Create_MissingClientCertificateFile_ThrowsFileNotFoundException()
    {
        var keyFile = Path.GetTempFileName();
        try
        {
            var options = new TelemetryOptions
            {
                Otlp = new OtlpOptions
                {
                    ClientCertificatePath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.pem"),
                    ClientKeyPath = keyFile
                }
            };

            var factory = OtlpHttpClientFactory.Create(options);
            Should.Throw<FileNotFoundException>(() => factory());
        }
        finally
        {
            File.Delete(keyFile);
        }
    }

    [Fact]
    public void Create_MissingClientKeyFile_ThrowsFileNotFoundException()
    {
        var certFile = Path.GetTempFileName();
        try
        {
            var options = new TelemetryOptions
            {
                Otlp = new OtlpOptions
                {
                    ClientCertificatePath = certFile,
                    ClientKeyPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.pem")
                }
            };

            var factory = OtlpHttpClientFactory.Create(options);
            Should.Throw<FileNotFoundException>(() => factory());
        }
        finally
        {
            File.Delete(certFile);
        }
    }

    [Fact]
    public void Create_WithoutMtls_SetsPooledConnectionLifetime()
    {
        var options = new TelemetryOptions();
        using var client = OtlpHttpClientFactory.Create(options)();

        var handlerField = typeof(HttpMessageInvoker).GetField("_handler", BindingFlags.Instance | BindingFlags.NonPublic);
        handlerField.ShouldNotBeNull();
        var handler = handlerField!.GetValue(client).ShouldBeOfType<SocketsHttpHandler>();
        handler.PooledConnectionLifetime.ShouldBe(TimeSpan.FromMinutes(15));
        handler.AllowAutoRedirect.ShouldBeFalse();
    }

    [Fact]
    public void Create_WithValidPemCertificateAndKey_ConfiguresMtlsAndDisposesCleanly()
    {
        var certPath = Path.Combine(Path.GetTempPath(), $"otlp-cert-{Guid.NewGuid():N}.pem");
        var keyPath = Path.Combine(Path.GetTempPath(), $"otlp-key-{Guid.NewGuid():N}.pem");
        try
        {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest("CN=otlp-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var selfSigned = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            File.WriteAllText(certPath, selfSigned.ExportCertificatePem());
            File.WriteAllText(keyPath, rsa.ExportPkcs8PrivateKeyPem());

            var options = new TelemetryOptions
            {
                Otlp = new OtlpOptions
                {
                    ClientCertificatePath = certPath,
                    ClientKeyPath = keyPath
                }
            };

            using var client = OtlpHttpClientFactory.Create(options)();
            var handlerField = typeof(HttpMessageInvoker).GetField("_handler", BindingFlags.Instance | BindingFlags.NonPublic);
            handlerField.ShouldNotBeNull();
            var delegating = handlerField!.GetValue(client).ShouldBeAssignableTo<DelegatingHandler>();
            var inner = delegating!.InnerHandler.ShouldBeOfType<SocketsHttpHandler>();
            inner.PooledConnectionLifetime.ShouldBe(TimeSpan.FromMinutes(15));
            inner.SslOptions.ClientCertificates.ShouldNotBeNull();
            inner.SslOptions.ClientCertificates!.Count.ShouldBe(1);
        }
        finally
        {
            if (File.Exists(certPath)) File.Delete(certPath);
            if (File.Exists(keyPath)) File.Delete(keyPath);
        }
    }
}
