using System;
using System.Collections.Generic;
using System.IO;
using System.Security;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Modules.Trust;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// The single trust gate for operator plugin directories, shared by <see cref="PluginManager"/> and
/// <see cref="Auth.AuthPluginHost"/>. It discovers the candidate assemblies (signed module directories excluded, ordinal order,
/// only files inside the directory), selects the trust anchor and hands out exactly the bytes it verified.
/// </summary>
/// <remarks>
/// The trust anchor is the SHA-256 list in <c>Plugins:TrustedPluginHashes</c> (configuration, ideally a read-only source).
/// <c>manifest.json</c> next to the DLLs is writable by whoever can drop DLLs, so it is only accepted as an additional statement that
/// must agree with the configuration; an unparsable manifest aborts loading. Without configured hashes, loading is refused outside
/// Development and whenever <c>Plugins:RequireIntegrityManifest</c> is set; in Development the local manifest (or nothing) is used
/// with a warning.
/// </remarks>
internal sealed class TrustedPluginDirectory
{
    internal const string ManifestFileName = "manifest.json";

    private TrustedPluginDirectory(string fullPath, IReadOnlyList<string> assemblyFiles, PluginTrustList? trustList)
    {
        FullPath = fullPath;
        AssemblyFiles = assemblyFiles;
        TrustList = trustList;
    }

    public string FullPath { get; }

    /// <summary>Full paths of the candidate assemblies in ordinal order.</summary>
    public IReadOnlyList<string> AssemblyFiles { get; }

    /// <summary>The hash allow-list, or <c>null</c> only for unverified Development loading.</summary>
    public PluginTrustList? TrustList { get; }

    /// <summary>
    /// Opens a plugin directory. Returns <c>null</c> when the path is empty, the directory does not exist or it holds no candidate
    /// assembly; throws <see cref="SecurityException"/> when no acceptable trust anchor exists or the manifest contradicts it.
    /// </summary>
    public static TrustedPluginDirectory? Open(
        string? directoryPath,
        PluginsOptions? plugins,
        bool isDevelopment,
        ILogger logger,
        string pluginKind)
    {
        ArgumentNullException.ThrowIfNull(logger);
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return null;
        }

        // Outside Development, a configured hash list says which plugins must be present: a missing directory or assembly is a startup
        // failure, because the hooks those plugins provide (authorization, row filters) would silently be gone.
        var requiresListedAssemblies = !isDevelopment && plugins?.TrustedPluginHashes is { Count: > 0 };
        var fullDirectoryPath = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullDirectoryPath))
        {
            if (requiresListedAssemblies)
            {
                throw new SecurityException(
                    $"Security error: Plugins:TrustedPluginHashes lists plugins, but the {pluginKind} directory '{fullDirectoryPath}' does not exist.");
            }

            logger.LogInformation("{PluginKind} directory '{Directory}' does not exist. Skipping plugin discovery.", pluginKind, fullDirectoryPath);
            return null;
        }

        var assemblyFiles = DiscoverAssemblies(fullDirectoryPath, logger, pluginKind);
        if (assemblyFiles.Count == 0)
        {
            if (requiresListedAssemblies && Directory.GetFiles(fullDirectoryPath, "*.dll", SearchOption.AllDirectories).Length == 0)
            {
                throw new SecurityException(
                    $"Security error: Plugins:TrustedPluginHashes lists plugins, but the {pluginKind} directory '{fullDirectoryPath}' holds no assembly.");
            }

            return null;
        }

        var trustList = SelectTrustAnchor(fullDirectoryPath, plugins, isDevelopment, logger);
        // A file that is not on the list is rejected with its own message when it is read, so that rule is checked first.
        if (requiresListedAssemblies && trustList is not null &&
            assemblyFiles.TrueForAll(file => trustList.TryGetExpectedHash(file, out _)) &&
            trustList.ListedEntriesWithoutAssembly(assemblyFiles) is { Count: > 0 } absent)
        {
            throw new SecurityException(
                $"Security error: Plugins:TrustedPluginHashes lists {string.Join(", ", absent)}, which {(absent.Count == 1 ? "is" : "are")} not present among the loadable assemblies of '{fullDirectoryPath}'.");
        }

        return new TrustedPluginDirectory(fullDirectoryPath, assemblyFiles, trustList);
    }

    /// <summary>Development is recognised only from the registered <see cref="IHostEnvironment"/>; no environment means production rules.</summary>
    public static bool IsDevelopment(IServiceProvider? serviceProvider) =>
        serviceProvider?.GetService(typeof(IHostEnvironment)) is IHostEnvironment env &&
        string.Equals(env.EnvironmentName, Environments.Development, StringComparison.OrdinalIgnoreCase);

    /// <summary>Reads the assembly once and returns exactly the bytes whose hash was verified (no TOCTOU window before loading).</summary>
    public byte[] ReadVerifiedAssembly(string fullDllPath) =>
        TrustList?.ReadVerifiedBytes(fullDllPath) ?? File.ReadAllBytes(fullDllPath);

    /// <summary>Parses <c>manifest.json</c>; any parse failure is a trust failure.</summary>
    internal static Dictionary<string, string> LoadManifestFailClosed(string manifestPath)
    {
        try
        {
            return IntegrityHashHelper.ParsePluginManifestJson(File.ReadAllText(manifestPath));
        }
        catch (Exception ex) when (ex is not SecurityException)
        {
            throw new SecurityException($"Security error: the plugin manifest '{manifestPath}' could not be parsed ({ex.GetType().Name}).", ex);
        }
    }

    private static List<string> DiscoverAssemblies(string fullDirectoryPath, ILogger logger, string pluginKind)
    {
        var rawDllFiles = Directory.GetFiles(fullDirectoryPath, "*.dll", SearchOption.AllDirectories);
        var dllFiles = new List<string>(rawDllFiles.Length);
        foreach (var candidateDll in rawDllFiles)
        {
            if (IntegrityHashHelper.ContainsModuleManifestInHierarchy(fullDirectoryPath, candidateDll))
            {
                logger.LogWarning("Skipping signed module assembly '{DllPath}' during {PluginKind} discovery.", candidateDll, pluginKind);
                continue;
            }

            var fullDllPath = Path.GetFullPath(candidateDll);
            var relativePath = Path.GetRelativePath(fullDirectoryPath, fullDllPath);
            if (relativePath.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relativePath))
            {
                logger.LogWarning("Skipping plugin DLL outside configured directory: '{DllPath}'", candidateDll);
                continue;
            }

            dllFiles.Add(fullDllPath);
        }

        dllFiles.Sort(StringComparer.Ordinal);
        return dllFiles;
    }

    private static PluginTrustList? SelectTrustAnchor(
        string fullDirectoryPath,
        PluginsOptions? plugins,
        bool isDevelopment,
        ILogger logger)
    {
        var manifestPath = Path.Combine(fullDirectoryPath, ManifestFileName);
        var manifest = File.Exists(manifestPath) ? LoadManifestFailClosed(manifestPath) : null;
        var configuredHashes = plugins?.TrustedPluginHashes;

        if (configuredHashes is { Count: > 0 })
        {
            var trustList = new PluginTrustList(fullDirectoryPath, configuredHashes);
            if (manifest != null)
            {
                trustList.EnsureManifestConsistent(manifest);
            }

            return trustList;
        }

        if (plugins?.RequireIntegrityManifest == true || !isDevelopment)
        {
            throw new SecurityException(
                $"Security error: No trusted hashes (Plugins:TrustedPluginHashes) are configured for plugin directory '{fullDirectoryPath}'. manifest.json is not accepted as a trust anchor.");
        }

        if (manifest != null)
        {
            logger.LogWarning("Plugins:TrustedPluginHashes is empty; verifying plugins against the local manifest.json (Development only).");
            return new PluginTrustList(fullDirectoryPath, manifest);
        }

        logger.LogWarning("Loading plugins from '{Directory}' WITHOUT integrity verification (Development only).", fullDirectoryPath);
        return null;
    }
}
