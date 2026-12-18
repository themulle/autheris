using System.Security.Cryptography;
using Autheris.Application.Plugins;
using Autheris.Application.Security;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// #1935: server-managed plugin secrets (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>). They share the encrypted
/// <c>datasource_secrets</c> rows, the key-encryption key and the AAD binding of every other datasource secret; unlike those they can be
/// replaced in place (compare-and-replace on the previous ciphertext). Reads are cached per process for <see cref="PluginStoreCacheTtl"/>
/// only, so a replacement on another replica is seen within that bound; a local write drops the cached entry at once.
/// </summary>
public sealed partial class DefaultEnvironmentSecretProvider : IPluginSecretStore
{
    /// <summary>Upper bound for serving a replaced plugin secret from the cache of another replica.</summary>
    public static readonly TimeSpan PluginStoreCacheTtl = TimeSpan.FromSeconds(30);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _inMemoryETags = new(StringComparer.Ordinal);

    public bool IsAvailable => !HasStore || UseDevelopmentFallbackForPluginStore() || Cipher.IsAvailable;

    public PluginSecretMetadata Describe(string secretRef)
    {
        var canonical = RequireStoredPluginRef(secretRef);
        if (!HasStore || UseDevelopmentFallbackForPluginStore())
        {
            return _inMemorySecrets.ContainsKey(canonical) && _inMemoryETags.TryGetValue(canonical, out var memoryTag)
                ? new PluginSecretMetadata(canonical, true, memoryTag, null)
                : new PluginSecretMetadata(canonical, false, null, null);
        }

        var record = FindRecord(canonical);
        return record is null
            ? new PluginSecretMetadata(canonical, false, null, null)
            : new PluginSecretMetadata(canonical, true, ETagOf(record.Ciphertext), record.CreatedAt);
    }

    public PluginSecretWriteResult Write(string secretRef, byte[] value, string? expectedETag)
    {
        ArgumentNullException.ThrowIfNull(value);
        var canonical = RequireStoredPluginRef(secretRef);
        if (value.Length == 0 || value.Length > MaxPlaintextBytes)
        {
            throw new ArgumentException("The secret value must be between 1 byte and 16 KiB.", nameof(value));
        }

        if (!HasStore || UseDevelopmentFallbackForPluginStore())
        {
            return WriteInMemory(canonical, value, expectedETag);
        }

        var store = ResolveStore();
        var cipher = Cipher;
        var kekId = cipher.KekId ?? throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        var blob = cipher.Encrypt(canonical, value);
        var record = new DatasourceSecretRecord(canonical, ExtractDomain(canonical), kekId, blob, _timeProvider.GetUtcNow());
        try
        {
            if (expectedETag is null)
            {
                return store.TryInsert(record)
                    ? Written(canonical, blob)
                    : new PluginSecretWriteResult(PluginSecretWriteStatus.AlreadyExists, null);
            }

            var current = FindRecord(canonical);
            if (current is null || !string.Equals(ETagOf(current.Ciphertext), expectedETag, StringComparison.Ordinal))
            {
                return new PluginSecretWriteResult(PluginSecretWriteStatus.PreconditionFailed, null);
            }

            return store.TryReplace(record, current.Ciphertext)
                ? Written(canonical, blob)
                : new PluginSecretWriteResult(PluginSecretWriteStatus.PreconditionFailed, null);
        }
        catch (Exception ex) when (ex is not ArgumentException and not InvalidOperationException)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }
    }

    private PluginSecretWriteResult Written(string canonical, byte[] blob)
    {
        _datasourceCache.TryRemove(canonical, out _);
        return new PluginSecretWriteResult(PluginSecretWriteStatus.Written, ETagOf(blob));
    }

    private PluginSecretWriteResult WriteInMemory(string canonical, byte[] value, string? expectedETag)
    {
        lock (_inMemoryETags)
        {
            var exists = _inMemorySecrets.ContainsKey(canonical);
            if (expectedETag is null && exists)
            {
                return new PluginSecretWriteResult(PluginSecretWriteStatus.AlreadyExists, null);
            }

            if (expectedETag is not null &&
                (!exists || !_inMemoryETags.TryGetValue(canonical, out var current) || !string.Equals(current, expectedETag, StringComparison.Ordinal)))
            {
                return new PluginSecretWriteResult(PluginSecretWriteStatus.PreconditionFailed, null);
            }

            var tag = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            _inMemorySecrets[canonical] = (byte[])value.Clone();
            _inMemoryETags[canonical] = tag;
            return new PluginSecretWriteResult(PluginSecretWriteStatus.Written, tag);
        }
    }

    private DatasourceSecretRecord? FindRecord(string canonical)
    {
        var store = ResolveStore();
        try
        {
            return store.Find(canonical);
        }
        catch (Exception ex)
        {
            LogStoreFailure(ex);
            throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        }
    }

    /// <summary>The version of a stored value: a digest of its ciphertext (fresh nonce per write), never of the plaintext.</summary>
    private static string ETagOf(byte[] ciphertext) => Convert.ToHexStringLower(SHA256.HashData(ciphertext))[..32];

    private static string RequireStoredPluginRef(string secretRef)
    {
        if (!Autheris.Application.Plugins.PluginTableConfiguration.IsStoredPluginRef(secretRef, out var canonical))
        {
            throw new ArgumentException("The reference is not a server-managed plugin secret reference.", nameof(secretRef));
        }

        return canonical;
    }

    private bool UseDevelopmentFallbackForPluginStore() => UseDevelopmentFallback();
}
