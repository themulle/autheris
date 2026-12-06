using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Autheris.Application.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Security;

public sealed partial class DefaultEnvironmentSecretProvider
{
    private const int MaxPlaintextBytes = 16 * 1024;
    private const int MaxCacheEntries = 4096;
    private const string GitSyncMountFolder = "autheris-datasource";
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<string, CachedSecret> _datasourceCache = new(StringComparer.Ordinal);
    private DatasourceSecretCipher? _cipher;
    private int _developmentFallbackLogged;

    private readonly record struct CachedSecret(byte[] Value, DateTimeOffset ExpiresAt);

    [GeneratedRegex(@"^datasource:(?<domain>[a-z0-9_-]{1,64}):_gitsync:(?<source>[a-z][a-z0-9_-]{0,62}):(?<key>[a-z0-9][a-z0-9_-]{0,63})\z", RegexOptions.CultureInvariant)]
    private static partial Regex GitSyncRefRegex();

    private DatasourceSecretCipher Cipher => _cipher ??= new DatasourceSecretCipher(this);

    private bool HasStore => _datasourceStore is not null || _datasourceStoreFactory is not null;

    /// <summary>
    /// Resolves the store on first use, so constructing the provider never needs the governance dialect, its options or the connection string
    /// (this breaks the dependency cycle with option configuration). Any resolution failure is the generic fail-closed error and is retried later.
    /// </summary>
    private IDatasourceSecretStore ResolveStore()
    {
        if (Volatile.Read(ref _datasourceStore) is { } existing)
        {
            return existing;
        }

        try
        {
            var created = _datasourceStoreFactory?.Invoke() ?? throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
            Interlocked.CompareExchange(ref _datasourceStore, created, null);
            return _datasourceStore!;
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }
    }

    private bool IsDevelopmentEnvironment => _environment is not null && _environment.IsDevelopment();

    private void SetDatasourceSecret(string secretRef, byte[] secretBytes)
    {
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out var canonical))
        {
            throw new ArgumentException("The datasource secret reference is not a valid canonical reference.", nameof(secretRef));
        }

        if (DatasourceSecretRefPolicy.IsGitSyncRef(canonical))
        {
            throw new ArgumentException("Git-sync secret references are provisioned by the operator and cannot be set at runtime.", nameof(secretRef));
        }

        if (secretBytes.Length > MaxPlaintextBytes)
        {
            throw new ArgumentException("The secret value is too large.", nameof(secretBytes));
        }

        if (!HasStore || UseDevelopmentFallback())
        {
            _inMemorySecrets[secretRef] = secretBytes;
            return;
        }

        var store = ResolveStore();

        var cipher = Cipher;
        var kekId = cipher.KekId ?? throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        var blob = cipher.Encrypt(canonical, secretBytes);
        var record = new DatasourceSecretRecord(canonical, ExtractDomain(canonical), kekId, blob, _timeProvider.GetUtcNow());
        bool inserted;
        try
        {
            inserted = store.TryInsert(record);
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        if (!inserted)
        {
            throw new ArgumentException("An existing secret reference is never overwritten.", nameof(secretRef));
        }
    }

    private byte[] GetDatasourceSecret(string secretRef)
    {
        if (!DatasourceSecretRefPolicy.TryCanonicalize(secretRef, out var canonical))
        {
            throw new KeyNotFoundException("datasource secret not found");
        }

        if (DatasourceSecretRefPolicy.IsGitSyncRef(canonical))
        {
            return ResolveGitSyncFile(canonical);
        }

        if (!HasStore || UseDevelopmentFallback())
        {
            return _inMemorySecrets.TryGetValue(secretRef, out var memorySecret)
                ? memorySecret
                : throw new KeyNotFoundException("datasource secret not found");
        }

        var now = _timeProvider.GetUtcNow();
        if (_datasourceCache.TryGetValue(canonical, out var cached))
        {
            if (cached.ExpiresAt > now)
            {
                return (byte[])cached.Value.Clone();
            }

            _datasourceCache.TryRemove(canonical, out _);
        }

        var store = ResolveStore();
        DatasourceSecretRecord? record;
        try
        {
            record = store.Find(canonical);
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        if (record is null)
        {
            throw new KeyNotFoundException("datasource secret not found");
        }

        if (!string.Equals(record.SecretRef, canonical, StringComparison.Ordinal) || record.Ciphertext is null)
        {
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        var plaintext = Cipher.Decrypt(canonical, record.KekId, record.Ciphertext);
        Remember(canonical, plaintext, now);
        return plaintext;
    }

    private void Remember(string canonical, byte[] plaintext, DateTimeOffset now)
    {
        if (_datasourceCache.Count >= MaxCacheEntries)
        {
            foreach (var entry in _datasourceCache)
            {
                if (entry.Value.ExpiresAt <= now)
                {
                    _datasourceCache.TryRemove(entry.Key, out _);
                }
            }

            if (_datasourceCache.Count >= MaxCacheEntries)
            {
                _datasourceCache.Clear();
            }
        }

        _datasourceCache[canonical] = new CachedSecret((byte[])plaintext.Clone(), now + CacheTtl);
    }

    /// <summary>The in-memory map replaces the store only in Development while no key-encryption secret can be resolved.</summary>
    private bool UseDevelopmentFallback()
    {
        if (!IsDevelopmentEnvironment || Cipher.IsAvailable)
        {
            return false;
        }

        if (Interlocked.Exchange(ref _developmentFallbackLogged, 1) == 0)
        {
            _logger?.LogWarning("DatasourceSecretStoreDevelopmentFallback: no datasource secret key-encryption secret is configured; datasource secrets stay process-local in Development.");
        }

        return true;
    }

    private byte[] ResolveGitSyncFile(string canonical)
    {
        var match = GitSyncRefRegex().Match(canonical);
        if (!match.Success)
        {
            throw new KeyNotFoundException("datasource secret not found");
        }

        var root = Path.Combine(_secretsDirectory, GitSyncMountFolder);
        var fullPath = Path.GetFullPath(Path.Combine(root, match.Groups["domain"].Value, match.Groups["source"].Value, match.Groups["key"].Value));
        var allowedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (!fullPath.StartsWith(allowedRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal) || !File.Exists(fullPath))
        {
            throw new KeyNotFoundException("datasource secret not found");
        }

        byte[] bytes;
        try
        {
            // Only regular files are opened: a FIFO or device would block or stream forever.
            if (!IsRegularFile(fullPath))
            {
                throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
            }

            bytes = ReadSecretFile(fullPath, allowedRoot, canonical, MaxPlaintextBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        if (bytes.Length == 0)
        {
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }

        return bytes;
    }

    /// <summary>
    /// True only for a regular file (after resolving links). The file system entry type is taken from the tar writer's lstat-based
    /// detection, which classifies FIFOs, sockets and devices without opening them, so a special file can never block or stream forever.
    /// </summary>
    private static bool IsRegularFile(string path)
    {
        var info = new FileInfo(path);
        var target = info.LinkTarget is null ? info : info.ResolveLinkTarget(true) as FileInfo;
        if (target is null || !target.Exists || (target.Attributes & FileAttributes.Directory) != 0 || target.Length > MaxPlaintextBytes)
        {
            return false;
        }

        // The BCL exposes no file type for a path, so the tar header is used: the writer classifies the entry with lstat (regular file,
        // FIFO, socket, device) and does not open FIFOs or devices. For a regular file it also copies the content (at most 16 KiB, checked
        // above) into this buffer, which is therefore zeroed afterwards.
        using var buffer = new MemoryStream();
        try
        {
            using (var writer = new System.Formats.Tar.TarWriter(buffer, leaveOpen: true))
            {
                writer.WriteEntry(target.FullName, "entry");
            }

            buffer.Position = 0;
            using var reader = new System.Formats.Tar.TarReader(buffer, leaveOpen: true);
            var entry = reader.GetNextEntry();
            return entry is not null &&
                   entry.EntryType is System.Formats.Tar.TarEntryType.RegularFile or System.Formats.Tar.TarEntryType.V7RegularFile;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
        }
    }

    private static string ExtractDomain(string canonical)
    {
        var start = DatasourceSecretRefPolicy.Namespace.Length;
        var end = canonical.IndexOf(':', start, StringComparison.Ordinal);
        var domain = end < 0 ? canonical[start..] : canonical[start..end];
        return domain.Length > 64 ? domain[..64] : domain;
    }

    private void LogStoreFailure(Exception ex) =>
        _logger?.LogWarning("Datasource secret store operation failed ({ExceptionType}).", ex.GetType().Name);
}
