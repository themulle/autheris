using System;
using System.ComponentModel.DataAnnotations;
using System.IO;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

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

    /// <summary>Registers Data Protection once, with the shared application name and, when configured, a persisted key ring.</summary>
    public static IServiceCollection AddAutherisDataProtection(this IServiceCollection services, GatewayOptions options)
    {
        var builder = services.AddDataProtection().SetApplicationName(ApplicationName);
        if (ResolveKeyDirectory(options) is { } directory)
        {
            builder.PersistKeysToFileSystem(new DirectoryInfo(directory));
        }

        return services;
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
