using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using System.Linq;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Autheris.Api.Security;

/// <summary>
/// Single registration point of ASP.NET Core Data Protection and resolution of the key ring directory. The directory comes from
/// <c>Gateway:DataProtection:KeyDirectory</c>; the older <c>Authentication:BasicAuth:Session:KeyDirectory</c> is still honoured. When both
/// are set they must name the same directory; a conflict aborts the start instead of silently picking one.
/// </summary>
public static class DataProtectionKeyRing
{
    public const string ApplicationName = "Autheris.Gateway";

    public const string PerProcessWarning =
        "Data Protection keys are per process; protected values (list cursors, webhook URLs, TOTP secrets) do not survive a restart or work across replicas. " +
        "Set Gateway:DataProtection:KeyDirectory to a shared directory.";

    public const string MultiReplicaFailure =
        "Gateway:DataProtection:KeyDirectory is required with HighAvailability:Replicas above 1 or MultiNodeClusterMode: " +
        "every replica must share one Data Protection key ring, otherwise protected cursors, webhook URLs, TOTP secrets and cookies fail across replicas.";

    public const string UnencryptedKeyRingFailure =
        "Gateway:DataProtection:Certificate:Path is required outside Development when the Data Protection key ring is persisted " +
        "(Gateway:DataProtection:KeyDirectory or Authentication:BasicAuth:Session:KeyDirectory): the keys must be encrypted at rest.";

    public const string UnencryptedKeyRingWarning =
        "The persisted Data Protection key ring is not encrypted at rest (allowed in Development only). " +
        "Set Gateway:DataProtection:Certificate:Path before running outside Development.";

    /// <summary>The configured key directory, or null when the key ring is per process. Throws when the two settings name different directories.</summary>
    public static string? ResolveKeyDirectory(GatewayOptions options)
    {
        var gateway = Normalize(options.DataProtection.KeyDirectory);
        var legacy = Normalize(options.Authentication.BasicAuth.Session.KeyDirectory);
        if (gateway is not null && legacy is not null && !SamePath(gateway, legacy))
        {
            throw new ValidationException(
                "Gateway:DataProtection:KeyDirectory and Authentication:BasicAuth:Session:KeyDirectory name different directories. " +
                "Set only Gateway:DataProtection:KeyDirectory, or make both identical.");
        }

        return gateway ?? legacy;
    }

    /// <summary>
    /// Creates the key directory when missing and proves it is writable by writing and deleting a temp file, so a read-only or root-owned
    /// volume fails the start instead of the first protected value. The message names the directory only.
    /// </summary>
    public static void EnsureWritable(string directory)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var probe = System.IO.Path.Combine(directory, ".write-probe-" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(probe, "probe");
            File.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            throw new ValidationException(
                $"Gateway:DataProtection:KeyDirectory '{directory}' is not writable by the gateway process; the key ring needs a writable shared volume (check ownership and mode for the container user).");
        }
    }

    /// <summary>True when a key encryption certificate is configured (Gateway:DataProtection:Certificate:Path).</summary>
    public static bool HasKeyEncryptionCertificate(GatewayOptions options) =>
        !string.IsNullOrWhiteSpace(options.DataProtection.Certificate.Path);

    /// <summary>
    /// Registers Data Protection once, with the shared application name and, when configured, a persisted key ring. With a key encryption
    /// certificate the keys are encrypted at rest; the certificate and the listed old certificates decrypt them. The certificates are loaded
    /// here because the decryption certificates can only be handed to Data Protection at registration; a load failure aborts the start, and so
    /// does a non-expired key in the ring that none of them can decrypt (<see cref="DataProtectionKeyRingCertificateCheck"/>).
    /// </summary>
    public static IServiceCollection AddAutherisDataProtection(
        this IServiceCollection services,
        GatewayOptions options,
        IHostEnvironment? environment = null,
        IConfiguration? configuration = null)
    {
        var builder = services.AddDataProtection().SetApplicationName(ApplicationName);
        if (ResolveKeyDirectory(options) is { } directory)
        {
            builder.PersistKeysToFileSystem(new DirectoryInfo(directory));
            if (HasKeyEncryptionCertificate(options))
            {
                var resolveSecret = SecretResolver(services, environment, configuration);
                var current = DataProtectionKeyEncryption.Load(options.DataProtection.Certificate, DataProtectionKeyEncryption.CertificateKey, resolveSecret);
                var decryption = options.DataProtection.DecryptionCertificates
                    .Select((certificate, index) => DataProtectionKeyEncryption.Load(
                        certificate, $"{DataProtectionKeyEncryption.DecryptionCertificatesKey}:{index}", resolveSecret))
                    .Prepend(current)
                    .ToArray();
                // keys that no configured certificate decrypts fail the start here instead of being skipped (Data Protection would then
                // create a new key and every value sealed with the old ones would be lost); a renewal that kept the RSA key gets an alias.
                var aliases = DataProtectionKeyRingCertificateCheck.Verify(directory, decryption, TimeProvider.System.GetUtcNow());
                builder.ProtectKeysWithCertificate(current);
                builder.UnprotectKeysWithAnyCertificate([.. decryption, .. aliases]);
            }
        }

        return services;
    }

    // registration runs before the container exists: the host configuration and environment (passed in, else registered instances) back the
    // secret lookup (file:/run/secrets, Key Vault, configuration or environment aliases). A missing environment counts as production.
    private static Func<string, string> SecretResolver(IServiceCollection services, IHostEnvironment? environment, IConfiguration? configuration)
    {
        configuration ??= services.LastOrDefault(d => d.ServiceType == typeof(IConfiguration))?.ImplementationInstance as IConfiguration;
        environment ??= services.LastOrDefault(d => d.ServiceType == typeof(IHostEnvironment))?.ImplementationInstance as IHostEnvironment;
        var provider = new DefaultEnvironmentSecretProvider(configuration, environment);
        return reference => SecretReferenceResolver.Resolve(
            provider, reference, environment, allowPlaintextInDevelopment: false, logger: null, "Data Protection certificate password")
            ?? throw new System.Security.SecurityException("Data Protection certificate password reference is empty.");
    }

    private static string? Normalize(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool SamePath(string a, string b)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(
            System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(a)),
            System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(b)),
            comparison);
    }
}
