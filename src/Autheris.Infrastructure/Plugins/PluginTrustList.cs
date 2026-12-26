using System.Security;
using System.Security.Cryptography;
using Autheris.Infrastructure.Modules.Trust;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// SEC M-27: Allow-list of SHA-256 hashes for every file (plugin, managed dependency, native library) that may be
/// loaded from a plugin directory. Keys are either the path relative to the plugin directory (forward slashes) or
/// the bare file name.
/// </summary>
public sealed class PluginTrustList
{
    private readonly string _rootDirectory;
    private readonly Dictionary<string, string> _hashes;

    public PluginTrustList(string rootDirectory, IReadOnlyDictionary<string, string> hashes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootDirectory);
        ArgumentNullException.ThrowIfNull(hashes);
        _rootDirectory = Path.GetFullPath(rootDirectory);
        _hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in hashes)
        {
            if (!string.IsNullOrWhiteSpace(key) && !string.IsNullOrWhiteSpace(value))
            {
                _hashes[NormalizeKey(key)] = value.Trim();
            }
        }
    }

    public bool TryGetExpectedHash(string fullPath, out string expectedHash)
    {
        var normalizedFull = Path.GetFullPath(fullPath);
        var relative = Path.GetRelativePath(_rootDirectory, normalizedFull);
        if (relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative))
        {
            expectedHash = string.Empty;
            return false;
        }

        if (_hashes.TryGetValue(NormalizeKey(relative), out var byRelative))
        {
            expectedHash = byRelative;
            return true;
        }

        if (_hashes.TryGetValue(Path.GetFileName(normalizedFull), out var byName))
        {
            expectedHash = byName;
            return true;
        }

        expectedHash = string.Empty;
        return false;
    }

    /// <summary>
    /// The configured entries without a file (by relative path or file name). A <c>.dll</c> has to be among the discovered assemblies; any
    /// other entry (a native library such as <c>libname.so</c>, which is loaded on demand) has to exist in the directory.
    /// </summary>
    public IReadOnlyList<string> ListedEntriesWithoutFile(IEnumerable<string> assemblyFullPaths)
    {
        ArgumentNullException.ThrowIfNull(assemblyFullPaths);
        var assemblies = KeysOf(assemblyFullPaths);
        HashSet<string>? files = null;
        return _hashes.Keys
            .Where(key => !(key.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                ? assemblies
                : files ??= KeysOf(Directory.EnumerateFiles(_rootDirectory, "*", SearchOption.AllDirectories))).Contains(key))
            .Order(StringComparer.Ordinal)
            .ToList();
    }

    private HashSet<string> KeysOf(IEnumerable<string> fullPaths)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fullPath in fullPaths)
        {
            var full = Path.GetFullPath(fullPath);
            keys.Add(NormalizeKey(Path.GetRelativePath(_rootDirectory, full)));
            keys.Add(Path.GetFileName(full));
        }

        return keys;
    }

    /// <summary>Reads the file once, verifies its hash and returns exactly the verified bytes.</summary>
    public byte[] ReadVerifiedBytes(string fullPath)
    {
        var fileName = Path.GetFileName(fullPath);
        if (!TryGetExpectedHash(fullPath, out var expectedHash))
        {
            throw new SecurityException($"Security error: Plugin file '{fileName}' is not listed in Plugins:TrustedPluginHashes.");
        }

        var bytes = File.ReadAllBytes(fullPath);
        VerifyBytes(fileName, bytes, expectedHash);
        return bytes;
    }

    /// <summary>Verifies a file without keeping its bytes (native libraries are loaded by path).</summary>
    public void VerifyFile(string fullPath) => ReadVerifiedBytes(fullPath);

    /// <summary>A manifest may only repeat what the configuration says; any deviation aborts plugin loading.</summary>
    public void EnsureManifestConsistent(IReadOnlyDictionary<string, string> manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        foreach (var (file, manifestHash) in manifest)
        {
            var key = NormalizeKey(file);
            string? configured;
            if (!_hashes.TryGetValue(key, out configured) && !_hashes.TryGetValue(Path.GetFileName(key), out configured))
            {
                throw new SecurityException($"Security error: manifest.json lists '{file}', which is not configured in Plugins:TrustedPluginHashes.");
            }

            if (!HashesEqual(configured, manifestHash))
            {
                throw new SecurityException($"Security error: manifest.json contradicts the configured integrity value for '{file}'.");
            }
        }
    }

    internal static void VerifyBytes(string fileName, byte[] bytes, string expectedHash)
    {
        var actualHashBytes = IntegrityHashHelper.ComputeSha256Bytes(bytes);
        var actualHash = Convert.ToHexString(actualHashBytes);
        if (!IntegrityHashHelper.FixedTimeEqualsHex((expectedHash ?? string.Empty).Trim(), actualHashBytes))
        {
            throw new SecurityException($"Security error: Integrity check failed for plugin '{fileName}'. Expected SHA-256: {expectedHash}, actual: {actualHash}");
        }
    }

    private static bool HashesEqual(string? expectedHex, string? actualHex)
    {
        byte[] actual;
        try
        {
            actual = Convert.FromHexString((actualHex ?? string.Empty).Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        return IntegrityHashHelper.FixedTimeEqualsHex((expectedHex ?? string.Empty).Trim(), actual);
    }

    private static string NormalizeKey(string key) => key.Replace('\\', '/').TrimStart('.', '/');
}
