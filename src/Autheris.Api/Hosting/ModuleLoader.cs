namespace Autheris.Api.Hosting;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
using System.Security;
using System.Security.Cryptography;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Security;
using Autheris.Application.State;
using Autheris.Domain.Interfaces;
using Autheris.Infrastructure.Modules.Trust;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>
/// Represents a verified and activated module loaded by <see cref="ModuleLoader"/>.
/// </summary>
public sealed record LoadedModuleDescriptor(
    string Id,
    ModuleManifest Manifest,
    IAutherisModule Instance,
    ModuleAssemblyLoadContext LoadContext);

/// <summary>
/// Result of running <see cref="ModuleLoader"/> at startup.
/// </summary>
public sealed class ModuleLoadResult
{
    public ModuleLoadResult(IReadOnlyList<LoadedModuleDescriptor> modules)
    {
        ArgumentNullException.ThrowIfNull(modules);
        Modules = modules;
    }

    public IReadOnlyList<LoadedModuleDescriptor> Modules { get; }

    public IReadOnlyList<string> LoadedModuleIds =>
        Modules.Select(m => m.Id).ToArray();

    public IReadOnlyList<string> ClaimedConfigurationSections =>
        Modules.SelectMany(m => m.Instance.ConfigurationSections).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    /// <summary>
    /// Maps HTTP endpoints for all loaded modules through <see cref="ModuleEndpointRegistrar"/> and runs post-mapping verification.
    /// </summary>
    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        foreach (var module in Modules)
        {
            var before = ModuleEndpointRegistrar.CaptureEndpointSnapshot(endpoints);
            var registrar = new ModuleEndpointRegistrar(endpoints, module.Id);
            module.Instance.MapEndpoints(registrar);
            ModuleEndpointRegistrar.VerifyModuleEndpoints(endpoints, module.Id, before);
        }
    }
}

/// <summary>
/// Loads, verifies, and initializes out-of-core signed modules from <c>Gateway:Modules:Path</c>
/// according to the ordered allowlist in <c>Gateway:Modules:Enabled</c>.
/// </summary>
public sealed class ModuleLoader
{
    public const string DefaultModulesPath = "/app/modules";
    public const string DefaultAbstractionsVersion = "2.0.0";
    public const string EmbeddedPublicKeyResourceName = "Autheris.Api.Hosting.Keys.module-release-pub.pem";
    public const string EmbeddedKeyResourcePrefix = "Autheris.Api.Hosting.Keys.module-release-";

    public const string EnabledConfigKey = "Gateway:Modules:Enabled";
    public const string PathConfigKey = "Gateway:Modules:Path";
    public const string AllowUnsignedConfigKey = "Gateway:Modules:AllowUnsignedInDevelopment";
    public const string WorkspacePathConfigKey = "Gateway:Modules:WorkspacePath";
    public const string MinVersionsConfigKey = "Gateway:Modules:MinVersions";
    public const string RevokedKeyIdsConfigKey = "Gateway:Modules:RevokedKeyIds";

    private readonly ECDsa? _publicKeyOverride;
    private readonly IReadOnlyDictionary<string, ECDsa>? _keyringOverride;
    private readonly string _hostVersion;
    private readonly string _abstractionsVersion;
    private readonly Func<string, bool>? _isDirectoryWritableOverride;
    private readonly Func<string, uint?>? _ownerUidProbe;
    private readonly ILogger<ModuleLoader> _logger;

    public ModuleLoader(
        ECDsa? publicKeyOverride = null,
        string? hostVersion = null,
        string abstractionsVersion = DefaultAbstractionsVersion,
        Func<string, bool>? isDirectoryWritableOverride = null,
        ILogger<ModuleLoader>? logger = null,
        IReadOnlyDictionary<string, ECDsa>? keyring = null,
        Func<string, uint?>? ownerUidProbe = null)
    {
        _ownerUidProbe = ownerUidProbe;
        _publicKeyOverride = publicKeyOverride;
        _keyringOverride = keyring;
        _hostVersion = string.IsNullOrWhiteSpace(hostVersion) ? ResolveHostVersion() : hostVersion;
        _abstractionsVersion = string.IsNullOrWhiteSpace(abstractionsVersion) ? DefaultAbstractionsVersion : abstractionsVersion;
        _isDirectoryWritableOverride = isDirectoryWritableOverride;
        _logger = logger ?? NullLogger<ModuleLoader>.Instance;
    }

    /// <summary>
    /// Host version taken from the <c>Autheris.Api</c> informational version without build metadata.
    /// </summary>
    public static string ResolveHostVersion()
    {
        var assembly = typeof(ModuleLoader).Assembly;
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        var version = informational?.Split('+')[0];
        if (string.IsNullOrWhiteSpace(version))
        {
            version = assembly.GetName().Version?.ToString(3);
        }

        return string.IsNullOrWhiteSpace(version)
            ? throw new InvalidOperationException("The host assembly carries no version information.")
            : version;
    }

    /// <summary>
    /// Loads every embedded <c>Keys/module-release-*.pem</c> public key compiled into <c>Autheris.Api</c>, indexed by key id.
    /// </summary>
    public static ModuleKeyring LoadEmbeddedKeyring()
    {
        var assembly = typeof(ModuleLoader).Assembly;
        var keys = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        var owned = new List<ECDsa>();
        foreach (var resourceName in assembly.GetManifestResourceNames())
        {
            if (!resourceName.StartsWith(EmbeddedKeyResourcePrefix, StringComparison.Ordinal) ||
                !resourceName.EndsWith(".pem", StringComparison.Ordinal))
            {
                continue;
            }

            using var stream = assembly.GetManifestResourceStream(resourceName)!;
            using var reader = new StreamReader(stream);
            var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(reader.ReadToEnd());
            owned.Add(ecdsa);
            keys[ManifestSignatureVerifier.ComputeKeyId(ecdsa)] = ecdsa;
        }

        return new ModuleKeyring(keys, owned);
    }

    /// <summary>
    /// Loads the embedded release ECDSA P-256 public key compiled into <c>Autheris.Api</c>.
    /// </summary>
    public static ECDsa LoadEmbeddedReleasePublicKey()
    {
        var assembly = typeof(ModuleLoader).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedPublicKeyResourceName)
            ?? throw new InvalidOperationException($"Embedded module release public key '{EmbeddedPublicKeyResourceName}' was not found.");
        using var reader = new StreamReader(stream);
        var pem = reader.ReadToEnd();
        var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        return ecdsa;
    }

    /// <summary>
    /// Static convenience entry point for discovering, verifying, and configuring enabled modules.
    /// </summary>
    public static ModuleLoadResult LoadModules(
        IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        ILogger<ModuleLoader>? logger = null)
    {
        var loader = new ModuleLoader(logger: logger, ownerUidProbe: PlatformOwnerUidProbe);
        return loader.LoadAndConfigureServices(services, configuration, environment);
    }

    /// <summary>
    /// The production owner probe of the module directories: the numeric owner from the platform stat (links not followed). Outside
    /// Windows an owner that cannot be read is <see langword="null"/>, which the production check refuses like a non-root owner (fail
    /// closed). On Windows there is no numeric owner and the probe is absent; the directory attribute check still applies.
    /// </summary>
    public static Func<string, uint?>? PlatformOwnerUidProbe =>
        OperatingSystem.IsWindows() ? null : Autheris.Infrastructure.Modules.Trust.UnixFileStat.TryGetOwnerUid;

    /// <summary>
    /// Discovers, verifies, and calls <see cref="IAutherisModule.ConfigureServices"/> on all enabled modules.
    /// Fails closed with <see cref="ModuleLoadException"/> on any trust, version, permission, or security boundary violation.
    /// </summary>
    public ModuleLoadResult LoadAndConfigureServices(
        IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        IModuleHostContext? hostContext = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(environment);

        bool isDevelopment = environment.IsDevelopment();
        bool isProduction = environment.IsProduction() || !isDevelopment;
        bool allowUnsigned = ReadAllowUnsignedFlag(configuration);

        if (allowUnsigned && !isDevelopment)
        {
            throw new ModuleLoadException(
                "host",
                $"Configuration key '{AllowUnsignedConfigKey}' is true outside the Development environment ({environment.EnvironmentName}).");
        }

        string? configuredModulesRoot = configuration[PathConfigKey];
        string modulesRoot = string.IsNullOrWhiteSpace(configuredModulesRoot)
            ? DefaultModulesPath
            : configuredModulesRoot;

        var enabledIds = ReadEnabledModuleIds(configuration);

        // Enforce separate trust domains between customer plugin directories and module root directory
        VerifyPluginAndModuleDirectoriesDisjoint(configuration, modulesRoot, enabledIds.Count > 0);

        if (enabledIds.Count == 0)
        {
            ModuleSecurityGuards.VerifyFinalModuleOwnedPorts(services, []);
            ModuleSecurityGuards.VerifyCatalogClientWhenEnabled(services, configuration);
            return new ModuleLoadResult([]);
        }

        var effectiveHostContext = hostContext ?? new ModuleHostContext(TimeProvider.System, _hostVersion);

        string? workspacePath = configuration[WorkspacePathConfigKey];
        if (!string.IsNullOrWhiteSpace(workspacePath))
        {
            if (!isDevelopment)
            {
                throw new ModuleLoadException(
                    "host",
                    $"Configuration key '{WorkspacePathConfigKey}' is not allowed outside the Development environment ({environment.EnvironmentName}).");
            }

            if (!allowUnsigned)
            {
                throw new ModuleLoadException(
                    "host",
                    $"Configuration key '{WorkspacePathConfigKey}' requires '{AllowUnsignedConfigKey}' to be true.");
            }

            if (TryLoadWorkspaceModules(enabledIds, services, configuration, effectiveHostContext, isDevelopment, allowUnsigned, workspacePath, out var workspaceResult))
            {
                return workspaceResult;
            }

            throw new ModuleLoadException(enabledIds[0], $"Failed to load workspace modules from '{workspacePath}'.");
        }

        string fullModulesRoot = Path.GetFullPath(modulesRoot);
        if (!Directory.Exists(fullModulesRoot))
        {
            throw new ModuleLoadException(enabledIds[0], $"Module root directory '{fullModulesRoot}' does not exist.");
        }

        ModuleDirectoryPermissionCheck.VerifyDirectory(
            fullModulesRoot,
            isProduction,
            moduleId: enabledIds[0],
            isWritableOverride: _isDirectoryWritableOverride,
            ownerUidProbe: _ownerUidProbe);

        using var ownedKeyring = _keyringOverride is null && _publicKeyOverride is null ? LoadEmbeddedKeyring() : null;
        var revokedKeyIds = ReadRevokedKeyIds(configuration);
        var effectiveKeyring = BuildEffectiveKeyring(ownedKeyring, revokedKeyIds);

        var loadedModules = new List<LoadedModuleDescriptor>(enabledIds.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var moduleId in enabledIds)
        {
            ValidateModuleIdFormat(moduleId);

            if (!seenIds.Add(moduleId))
            {
                throw new ModuleLoadException(moduleId, $"Duplicate module id '{moduleId}' in '{EnabledConfigKey}'.");
            }

            var moduleDir = Path.Combine(fullModulesRoot, moduleId);
            var fullModuleDir = Path.GetFullPath(moduleDir);
            if (!fullModuleDir.StartsWith(fullModulesRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(moduleId, $"Module directory '{fullModuleDir}' escapes module root '{fullModulesRoot}'.");
            }

            if (!Directory.Exists(fullModuleDir))
            {
                throw new ModuleLoadException(moduleId, $"Module directory '{fullModuleDir}' does not exist.");
            }

            ModuleDirectoryPermissionCheck.VerifyDirectory(
                fullModuleDir,
                isProduction,
                moduleId: moduleId,
                isWritableOverride: _isDirectoryWritableOverride,
                ownerUidProbe: _ownerUidProbe);

            var manifestPath = Path.Combine(fullModuleDir, "module.json");
            if (!File.Exists(manifestPath))
            {
                throw new ModuleLoadException(moduleId, $"Missing module.json in '{fullModuleDir}'.");
            }

            ModuleManifest manifest;
            try
            {
                byte[] manifestBytes = File.ReadAllBytes(manifestPath);
                manifest = ModuleManifest.Parse(manifestBytes);
            }
            catch (Exception ex) when (ex is not ModuleLoadException)
            {
                throw new ModuleLoadException(moduleId, $"Invalid module.json: {ex.Message}", ex);
            }

            if (!string.Equals(manifest.Id, moduleId, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(
                    moduleId,
                    $"Manifest id '{manifest.Id}' does not match enabled module directory '{moduleId}'.");
            }

            VerifyVersionCompatibility(moduleId, "hostVersion", manifest.HostVersion, _hostVersion, exact: true);
            VerifyVersionCompatibility(moduleId, "abstractionsVersion", manifest.AbstractionsVersion, _abstractionsVersion);

            bool isUnsignedDev = allowUnsigned && isDevelopment && string.IsNullOrWhiteSpace(manifest.Signature);
            if (isUnsignedDev)
            {
                if (manifest.Files.Count == 0)
                {
                    throw new ModuleLoadException(
                        moduleId,
                        "Unsigned development manifests must list their files in 'Files' so that every file is hash-verified.");
                }

                _logger.LogWarning("Loading unsigned module '{ModuleId}' v{Version} because {Flag}=true in Development.", moduleId, manifest.Version, AllowUnsignedConfigKey);
            }
            else
            {
                if (string.IsNullOrWhiteSpace(manifest.Signature))
                {
                    throw new ModuleLoadException(moduleId, "Module manifest is unsigned and unsigned modules are not permitted.");
                }

                if (effectiveKeyring.Count > 0 &&
                    !string.IsNullOrWhiteSpace(manifest.KeyId) &&
                    revokedKeyIds.Contains(manifest.KeyId))
                {
                    throw new ModuleLoadException(moduleId, $"Manifest signing key '{manifest.KeyId}' has been revoked.");
                }

                if (!ManifestSignatureVerifier.VerifyManifest(manifest, effectiveKeyring, out var sigFailure))
                {
                    throw new ModuleLoadException(moduleId, sigFailure ?? "Manifest signature verification failed.");
                }
            }

            VerifyMinimumVersion(moduleId, manifest.Version, configuration.GetSection(MinVersionsConfigKey)[moduleId]);

            ModuleDirectoryPermissionCheck.VerifyFiles(
                fullModuleDir,
                manifest.Files.Select(f => f.Path),
                isProduction,
                moduleId,
                _isDirectoryWritableOverride);

            VerifiedModuleImage verifiedImage;
            try
            {
                verifiedImage = FileHashVerifier.VerifyAndLoad(
                    fullModuleDir,
                    manifest,
                    verifyHashes: true);
            }
            catch (Exception ex) when (ex is SecurityException or IOException or InvalidOperationException)
            {
                throw new ModuleLoadException(moduleId, ex.Message, ex);
            }

            var alc = new ModuleAssemblyLoadContext(verifiedImage);
            alc.EnsureNoHostAssemblyCollisions(AssemblyLoadContext.Default.Assemblies);

            Assembly entryAssembly;
            try
            {
                entryAssembly = alc.LoadEntryAssembly();
            }
            catch (Exception ex) when (ex is not ModuleLoadException)
            {
                throw new ModuleLoadException(moduleId, $"Failed to load entry assembly '{manifest.EntryAssembly}': {ex.Message}", ex);
            }

            Type? entryType = entryAssembly.GetType(manifest.EntryType, throwOnError: false, ignoreCase: false);
            if (entryType is null)
            {
                throw new ModuleLoadException(moduleId, $"Entry type '{manifest.EntryType}' was not found in '{manifest.EntryAssembly}'.");
            }

            if (entryType.IsAbstract || entryType.IsInterface || !typeof(IAutherisModule).IsAssignableFrom(entryType))
            {
                throw new ModuleLoadException(moduleId, $"Entry type '{manifest.EntryType}' does not implement '{nameof(IAutherisModule)}'.");
            }

            IAutherisModule moduleInstance;
            try
            {
                moduleInstance = (IAutherisModule)(Activator.CreateInstance(entryType)
                    ?? throw new ModuleLoadException(moduleId, $"Activator returned null for '{manifest.EntryType}'."));
            }
            catch (Exception ex) when (ex is not ModuleLoadException)
            {
                throw new ModuleLoadException(moduleId, $"Failed to instantiate module '{manifest.EntryType}': {ex.Message}", ex);
            }

            if (!string.Equals(moduleInstance.Id, moduleId, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(moduleId, $"Module instance Id '{moduleInstance.Id}' does not match manifest id '{moduleId}'.");
            }

            var scopedConfig = BuildScopedModuleConfiguration(moduleId, moduleInstance.ConfigurationSections, configuration);
            var protectedSnapshot = ModuleSecurityGuards.CaptureProtectedServicesSnapshot(services);
            var ownedPortsBefore = ModuleSecurityGuards.CaptureModuleOwnedPortDescriptors(services);
            var httpClientSnapshot = ModuleHttpClientGuard.CaptureClientConfiguration(services);

            try
            {
                moduleInstance.ConfigureServices(services, scopedConfig, effectiveHostContext);
            }
            catch (Exception ex) when (ex is not ModuleLoadException)
            {
                throw new ModuleLoadException(moduleId, $"ConfigureServices failed: {ex.Message}", ex);
            }

            ModuleSecurityGuards.VerifyProtectedServicesUnchanged(moduleId, services, protectedSnapshot, moduleInstance.GetType().Assembly);
            ModuleSecurityGuards.VerifyModuleOwnedPorts(moduleId, services, ownedPortsBefore);
            ModuleHttpClientGuard.VerifyModuleClientsUseSsrfHandler(moduleId, services, httpClientSnapshot);

            _logger.LogInformation("Loaded signed module '{ModuleId}' v{Version} (keyId: {KeyId}).", moduleId, manifest.Version, manifest.KeyId);
            _logger.LogInformation("ModuleLoaded: Id '{ModuleId}', Version '{Version}', KeyId '{KeyId}', Signed '{Signed}'", manifest.Id, manifest.Version, manifest.KeyId, true);
            loadedModules.Add(new LoadedModuleDescriptor(moduleId, manifest, moduleInstance, alc));
        }

        ModuleSecurityGuards.VerifyFinalModuleOwnedPorts(services, loadedModules.Select(m => m.Id).ToList());
        ModuleSecurityGuards.VerifyCatalogClientWhenEnabled(services, configuration);
        services.AddSingleton(new ModuleLoadResult(loadedModules));
        return new ModuleLoadResult(loadedModules);
    }

    private static HashSet<string> ReadRevokedKeyIds(IConfiguration configuration)
    {
        var revoked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var section = configuration.GetSection(RevokedKeyIdsConfigKey);
        if (!string.IsNullOrWhiteSpace(section.Value))
        {
            foreach (var part in section.Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                revoked.Add(part);
            }
        }

        foreach (var child in section.GetChildren())
        {
            if (!string.IsNullOrWhiteSpace(child.Value))
            {
                revoked.Add(child.Value.Trim());
            }
        }

        return revoked;
    }

    // Revocation can only remove keys; configuration never adds a trusted key.
    private IReadOnlyDictionary<string, ECDsa> BuildEffectiveKeyring(ModuleKeyring? owned, HashSet<string> revoked)
    {
        IEnumerable<KeyValuePair<string, ECDsa>> source;
        if (_keyringOverride is not null)
        {
            source = _keyringOverride;
        }
        else if (_publicKeyOverride is not null)
        {
            source = [new(ManifestSignatureVerifier.ComputeKeyId(_publicKeyOverride), _publicKeyOverride)];
        }
        else
        {
            source = owned!.Keys;
        }

        var effective = new Dictionary<string, ECDsa>(StringComparer.Ordinal);
        foreach (var (keyId, key) in source)
        {
            if (!revoked.Contains(keyId))
            {
                effective[keyId] = key;
            }
        }

        return effective;
    }

    internal static void VerifyMinimumVersion(string moduleId, string manifestVersion, string? minimumVersion)
    {
        if (!ModuleSemVer.TryParse(manifestVersion, out var actual))
        {
            throw new ModuleLoadException(moduleId, $"Manifest version '{manifestVersion}' is not a valid semantic version.");
        }

        if (string.IsNullOrWhiteSpace(minimumVersion))
        {
            return;
        }

        if (!ModuleSemVer.TryParse(minimumVersion, out var floor))
        {
            throw new ModuleLoadException(
                moduleId,
                $"Configured minimum version '{minimumVersion}' in '{MinVersionsConfigKey}' is not a valid semantic version.");
        }

        if (actual.CompareTo(floor) < 0)
        {
            throw new ModuleLoadException(
                moduleId,
                $"Module version '{manifestVersion}' is below the configured minimum version '{minimumVersion}'.");
        }
    }

    private static bool ReadAllowUnsignedFlag(IConfiguration configuration)
    {
        var raw = configuration[AllowUnsignedConfigKey];
        return bool.TryParse(raw, out var parsed) && parsed;
    }

    internal static List<string> ReadEnabledModuleIds(IConfiguration configuration)
    {
        var list = new List<string>();
        var section = configuration.GetSection(EnabledConfigKey);

        if (!string.IsNullOrWhiteSpace(section.Value))
        {
            foreach (var part in section.Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                list.Add(part);
            }
        }

        foreach (var child in section.GetChildren())
        {
            if (!string.IsNullOrWhiteSpace(child.Value))
            {
                list.Add(child.Value.Trim());
            }
        }

        return list;
    }

    private static void VerifyPluginAndModuleDirectoriesDisjoint(
        IConfiguration configuration,
        string modulesRoot,
        bool hasEnabledModules)
    {
        var pluginDirs = new[]
        {
            configuration["Gateway:Plugins:Directory"],
        };

        var fullModulesRoot = Path.GetFullPath(modulesRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        foreach (var pluginDir in pluginDirs)
        {
            if (string.IsNullOrWhiteSpace(pluginDir))
            {
                continue;
            }

            var fullPluginDir = Path.GetFullPath(pluginDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (string.Equals(fullPluginDir, fullModulesRoot, StringComparison.Ordinal) ||
                fullPluginDir.StartsWith(fullModulesRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
                fullModulesRoot.StartsWith(fullPluginDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(
                    hasEnabledModules ? "host" : "plugins",
                    $"Customer plugin directory '{fullPluginDir}' and module root directory '{fullModulesRoot}' must not be equal or nested.");
            }
        }
    }

    private static readonly System.Text.RegularExpressions.Regex ModuleIdPattern =
        new("^[a-z0-9]+([-_][a-z0-9]+)*$", System.Text.RegularExpressions.RegexOptions.CultureInvariant | System.Text.RegularExpressions.RegexOptions.NonBacktracking);

    private static void ValidateModuleIdFormat(string moduleId)
    {
        if (string.IsNullOrWhiteSpace(moduleId) || !ModuleIdPattern.IsMatch(moduleId))
        {
            throw new ModuleLoadException(
                string.IsNullOrWhiteSpace(moduleId) ? "unknown" : moduleId,
                $"Invalid module id '{moduleId}'.");
        }
    }

    private static void VerifyVersionCompatibility(
        string moduleId,
        string fieldName,
        string manifestVersion,
        string hostExpectedVersion,
        bool exact = false)
    {
        if (!TryParseVersion(manifestVersion, out var manifestParsed) ||
            !TryParseVersion(hostExpectedVersion, out var hostParsed))
        {
            throw new ModuleLoadException(
                moduleId,
                $"Invalid semantic version in '{fieldName}': manifest='{manifestVersion}', host='{hostExpectedVersion}'.");
        }

        if (exact)
        {
            if (manifestParsed.Major != hostParsed.Major ||
                manifestParsed.Minor != hostParsed.Minor ||
                manifestParsed.Patch != hostParsed.Patch ||
                !string.Equals(manifestParsed.Prerelease, hostParsed.Prerelease, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(
                    moduleId,
                    $"Incompatible {fieldName} '{manifestVersion}'; host requires exactly '{hostExpectedVersion}' (build metadata ignored).");
            }

            return;
        }

        if (manifestParsed.Major != hostParsed.Major || manifestParsed.Minor != hostParsed.Minor)
        {
            throw new ModuleLoadException(
                moduleId,
                $"Incompatible {fieldName} '{manifestVersion}'; host requires '{hostExpectedVersion}' (major.minor match).");
        }
    }

    private static bool TryParseVersion(string versionText, out (int Major, int Minor, int Patch, string Prerelease) result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(versionText))
        {
            return false;
        }

        var withoutBuild = versionText.Split('+')[0];
        var dash = withoutBuild.IndexOf('-', StringComparison.Ordinal);
        var core = dash < 0 ? withoutBuild : withoutBuild[..dash];
        var prerelease = dash < 0 ? string.Empty : withoutBuild[(dash + 1)..];
        if (Version.TryParse(core, out var parsed) && parsed.Build >= 0 && parsed.Revision < 0)
        {
            result = (parsed.Major, parsed.Minor, parsed.Build, prerelease);
            return true;
        }

        return false;
    }

    internal static IConfiguration BuildScopedModuleConfiguration(
        string moduleId,
        IReadOnlyList<string> declaredSections,
        IConfiguration rootConfiguration)
    {
        var ownSection = ModuleSecurityGuards.OwnConfigSection(moduleId);
        if (ModuleSecurityGuards.IsHostConfigSection(ownSection))
        {
            throw new ModuleLoadException(
                moduleId,
                $"Module '{moduleId}' collides with the host configuration section '{ownSection}'.");
        }

        var entries = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (declaredSections is not null)
        {
            foreach (var sectionPath in declaredSections)
            {
                if (string.IsNullOrWhiteSpace(sectionPath))
                {
                    continue;
                }

                ModuleSecurityGuards.ValidateConfigClaim(moduleId, sectionPath);

                var section = rootConfiguration.GetSection(sectionPath);
                foreach (var kv in section.AsEnumerable(makePathsRelative: false))
                {
                    if (kv.Value is not null)
                    {
                        entries[kv.Key] = kv.Value;
                    }
                }
            }
        }

        return new ConfigurationBuilder()
            .AddInMemoryCollection(entries)
            .Build();
    }

    private bool TryLoadWorkspaceModules(
        IReadOnlyList<string> enabledIds,
        IServiceCollection services,
        IConfiguration configuration,
        IModuleHostContext effectiveHostContext,
        bool isDevelopment,
        bool allowUnsigned,
        string workspacePath,
        out ModuleLoadResult result)
    {
        result = new ModuleLoadResult([]);
        if (!isDevelopment || !allowUnsigned)
        {
            throw new ModuleLoadException("host", "Workspace modules require both Development environment and AllowUnsignedInDevelopment=true.");
        }

        var loadedModules = new List<LoadedModuleDescriptor>(enabledIds.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var workspaceRoot = Path.GetFullPath(workspacePath);

        foreach (var moduleId in enabledIds)
        {
            ValidateModuleIdFormat(moduleId);
            if (!seenIds.Add(moduleId))
            {
                throw new ModuleLoadException(moduleId, $"Duplicate module id '{moduleId}' in '{EnabledConfigKey}'.");
            }

            var pascal = string.Concat(moduleId.Split(['-', '_'], StringSplitOptions.RemoveEmptyEntries)
                .Select(p => char.ToUpperInvariant(p[0]) + p[1..]));
            var assemblyFileName = $"Autheris.Modules.{pascal}.dll";
            var moduleDllPath = FindWorkspaceModuleDll(workspaceRoot, pascal, assemblyFileName, out var moduleBinDir);
            if (moduleDllPath is null)
            {
                return false;
            }

            var actualFileName = Path.GetFileName(moduleDllPath);

            try
            {
                FileHashVerifier.EnsureNoSymlinkEscape(workspaceRoot, moduleDllPath);
            }
            catch (Exception ex)
            {
                throw new ModuleLoadException(moduleId, $"Symlink check failed: {ex.Message}", ex);
            }

            byte[] dllBytes = File.ReadAllBytes(moduleDllPath);
            var filesDict = new Dictionary<string, byte[]>(StringComparer.Ordinal)
            {
                [actualFileName] = dllBytes
            };

            if (moduleBinDir is not null && Directory.Exists(moduleBinDir))
            {
                var hostAssemblyNames = AssemblyLoadContext.Default.Assemblies
                    .Select(a => a.GetName().Name)
                    .Where(n => !string.IsNullOrEmpty(n))
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (var peerDll in Directory.EnumerateFiles(moduleBinDir, "*.dll", SearchOption.TopDirectoryOnly))
                {
                    var peerName = Path.GetFileName(peerDll);
                    var peerSimple = Path.GetFileNameWithoutExtension(peerDll);
                    if (!string.Equals(peerName, actualFileName, StringComparison.OrdinalIgnoreCase)
                        && !hostAssemblyNames.Contains(peerSimple))
                    {
                        filesDict[peerName] = File.ReadAllBytes(peerDll);
                    }
                }
            }

            var manifest = new ModuleManifest(
                Schema: 1,
                Id: moduleId,
                Version: _hostVersion,
                HostVersion: _hostVersion,
                AbstractionsVersion: _abstractionsVersion,
                EntryAssembly: actualFileName,
                EntryType: $"Autheris.Modules.{pascal}.{pascal}Module",
                Files: [new ModuleManifestFile(actualFileName, IntegrityHashHelper.ComputeSha256HexLower(dllBytes))],
                KeyId: "workspace",
                Signature: string.Empty);

            var verifiedImage = new VerifiedModuleImage(
                moduleId,
                moduleBinDir ?? Path.GetDirectoryName(moduleDllPath)!,
                manifest,
                filesDict);

            var alc = new ModuleAssemblyLoadContext(verifiedImage);
            var hostAssembliesWithoutSelf = AssemblyLoadContext.Default.Assemblies
                .Where(a => !string.Equals(a.GetName().Name, $"Autheris.Modules.{pascal}", StringComparison.OrdinalIgnoreCase));
            alc.EnsureNoHostAssemblyCollisions(hostAssembliesWithoutSelf);

            Assembly entryAssembly = alc.LoadEntryAssembly();

            var entryType = entryAssembly.GetType(manifest.EntryType, throwOnError: false, ignoreCase: false);
            if (entryType is null)
            {
                Type?[] candidateTypes;
                try
                {
                    candidateTypes = entryAssembly.GetTypes();
                }
                catch (ReflectionTypeLoadException ex)
                {
                    candidateTypes = ex.Types;
                }

                entryType = candidateTypes.FirstOrDefault(t => t != null && !t.IsAbstract && !t.IsInterface && typeof(IAutherisModule).IsAssignableFrom(t));
            }

            if (entryType is null)
            {
                throw new ModuleLoadException(moduleId, $"Entry type '{manifest.EntryType}' was not found in '{assemblyFileName}'.");
            }

            var moduleInstance = (IAutherisModule)(Activator.CreateInstance(entryType)
                ?? throw new ModuleLoadException(moduleId, $"Activator returned null for '{entryType.FullName}'."));

            if (!string.Equals(moduleInstance.Id, moduleId, StringComparison.Ordinal))
            {
                throw new ModuleLoadException(moduleId, $"Module instance Id '{moduleInstance.Id}' does not match manifest id '{moduleId}'.");
            }

            var scopedConfig = BuildScopedModuleConfiguration(moduleId, moduleInstance.ConfigurationSections, configuration);
            var protectedSnapshot = ModuleSecurityGuards.CaptureProtectedServicesSnapshot(services);
            var ownedPortsBefore = ModuleSecurityGuards.CaptureModuleOwnedPortDescriptors(services);
            var httpClientSnapshot = ModuleHttpClientGuard.CaptureClientConfiguration(services);

            try
            {
                moduleInstance.ConfigureServices(services, scopedConfig, effectiveHostContext);
            }
            catch (Exception ex) when (ex is not ModuleLoadException)
            {
                throw new ModuleLoadException(moduleId, $"ConfigureServices failed: {ex.Message}", ex);
            }

            ModuleSecurityGuards.VerifyProtectedServicesUnchanged(moduleId, services, protectedSnapshot, moduleInstance.GetType().Assembly);
            ModuleSecurityGuards.VerifyModuleOwnedPorts(moduleId, services, ownedPortsBefore);
            ModuleHttpClientGuard.VerifyModuleClientsUseSsrfHandler(moduleId, services, httpClientSnapshot);

            _logger.LogWarning("Module '{ModuleId}' loaded from workspace path (unsigned)", moduleId);
            _logger.LogInformation("ModuleLoaded: Id '{ModuleId}', Version '{Version}', KeyId '{KeyId}', Signed '{Signed}'", manifest.Id, manifest.Version, manifest.KeyId, false);

            loadedModules.Add(new LoadedModuleDescriptor(moduleId, manifest, moduleInstance, alc));
        }

        ModuleSecurityGuards.VerifyFinalModuleOwnedPorts(services, loadedModules.Select(m => m.Id).ToList());
        ModuleSecurityGuards.VerifyCatalogClientWhenEnabled(services, configuration);
        result = new ModuleLoadResult(loadedModules);
        services.AddSingleton(result);
        return true;
    }

    private static string? FindWorkspaceModuleDll(string workspaceRoot, string pascal, string assemblyFileName, out string? moduleBinDir)
    {
        moduleBinDir = null;
        if (!Directory.Exists(workspaceRoot))
        {
            return null;
        }

        var found = Directory.EnumerateFiles(
                workspaceRoot,
                assemblyFileName,
                new EnumerationOptions { RecurseSubdirectories = true, MatchCasing = MatchCasing.CaseInsensitive })
            .FirstOrDefault();
        if (found is not null)
        {
            moduleBinDir = Path.GetDirectoryName(found);
            return found;
        }

        return null;
    }
}
