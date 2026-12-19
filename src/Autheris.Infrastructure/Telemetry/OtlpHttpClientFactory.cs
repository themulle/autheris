namespace Autheris.Infrastructure.Telemetry;

using System;
using System.IO;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Autheris.Domain.Options.Observability;

/// <summary>
/// Hardened HttpClient factory for OTLP export channels.
/// Enforces no auto-redirects, TLS &gt;= 1.2, no proxy by default, mTLS from mounted secrets.
/// </summary>
public static class OtlpHttpClientFactory
{
    private static readonly TimeSpan DefaultPooledConnectionLifetime = TimeSpan.FromMinutes(15);

    public static Func<HttpClient> Create(TelemetryOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var otlp = options.Otlp;

        return () =>
        {
            var hasCertPath = !string.IsNullOrWhiteSpace(otlp.ClientCertificatePath);
            var hasKeyPath = !string.IsNullOrWhiteSpace(otlp.ClientKeyPath);
            if (hasCertPath != hasKeyPath)
            {
                throw new InvalidOperationException(
                    "Both OTLP ClientCertificatePath and ClientKeyPath must be configured together for mTLS.");
            }

            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = otlp.UseSystemProxy,
                PooledConnectionLifetime = DefaultPooledConnectionLifetime,
                SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }
            };

            HttpMessageHandler rootHandler = handler;
            if (hasCertPath && hasKeyPath)
            {
                if (!File.Exists(otlp.ClientCertificatePath))
                {
                    handler.Dispose();
                    throw new FileNotFoundException(
                        "Configured OTLP client certificate file was not found.",
                        otlp.ClientCertificatePath);
                }

                if (!File.Exists(otlp.ClientKeyPath))
                {
                    handler.Dispose();
                    throw new FileNotFoundException(
                        "Configured OTLP client key file was not found.",
                        otlp.ClientKeyPath);
                }

                X509Certificate2? cert = null;
                try
                {
                    cert = X509Certificate2.CreateFromPemFile(otlp.ClientCertificatePath, otlp.ClientKeyPath);
                    handler.SslOptions.ClientCertificates = new X509CertificateCollection { cert };
                    rootHandler = new CertificateOwningHandler(handler, cert);
                }
                catch
                {
                    cert?.Dispose();
                    handler.Dispose();
                    throw;
                }
            }

            var client = new HttpClient(rootHandler, disposeHandler: true);
            if (otlp.Timeout > TimeSpan.Zero)
            {
                client.Timeout = otlp.Timeout;
            }

            return client;
        };
    }

    private sealed class CertificateOwningHandler : DelegatingHandler
    {
        private readonly X509Certificate2 _certificate;

        public CertificateOwningHandler(HttpMessageHandler innerHandler, X509Certificate2 certificate)
            : base(innerHandler)
        {
            _certificate = certificate;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _certificate.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
