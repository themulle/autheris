using System.Security.Cryptography;
using Autheris.Application.Plugins;
using Autheris.Application.Security;

namespace Autheris.Infrastructure.Security;

/// <summary>
/// #1935: server-managed plugin secrets (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>). They share the encrypted
/// <c>datasource_secrets</c> rows, the key-encryption key and the AAD binding of every other datasource secret; unlike those they can be
/// created through the plugin secret API. Replacement goes through <see cref="Replace"/> (#1936), which retains the previous version. Reads are
/// cached per process for <see cref="StoredSecretCacheTtl"/> only, so a replacement on another replica is seen within that bound; a local
/// write drops the cached entry at once.
/// </summary>
public sealed partial class DefaultEnvironmentSecretProvider : IPluginSecretStore
{
    /// <summary>Upper bound for serving a replaced stored secret from the cache of another replica (#1935, #1936).</summary>
    public static readonly TimeSpan StoredSecretCacheTtl = TimeSpan.FromSeconds(30);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _inMemoryETags = new(StringComparer.Ordinal);

    public bool IsAvailable => !HasStore || UseDevelopmentFallbackForPluginStore() || Cipher.IsAvailable;

    PluginSecretMetadata IPluginSecretStore.Describe(string secretRef)
    {
        var canonical = RequireStoredPluginRef(secretRef);
        var metadata = Describe(canonical);
        return new PluginSecretMetadata(canonical, metadata.Exists, metadata.ETag, metadata.UpdatedAt);
    }

    public PluginSecretWriteResult Write(string secretRef, byte[] value, string? expectedETag)
    {
        ArgumentNullException.ThrowIfNull(value);
        var canonical = RequireStoredPluginRef(secretRef);
        if (value.Length == 0 || value.Length > MaxPlaintextBytes)
        {
            throw new ArgumentException("The secret value must be between 1 byte and 16 KiB.", nameof(value));
        }

        if (expectedETag is not null)
        {
            // #1936: a replacement retains the previous version like every other stored secret.
            var replaced = Replace(canonical, value, expectedETag);
            return replaced.Status == ManagedSecretWriteStatus.Written
                ? new PluginSecretWriteResult(PluginSecretWriteStatus.Written, replaced.ETag)
                : new PluginSecretWriteResult(PluginSecretWriteStatus.PreconditionFailed, null);
        }

        if (!HasStore || UseDevelopmentFallbackForPluginStore())
        {
            return CreateInMemory(canonical, value);
        }

        var store = ResolveStore();
        var cipher = Cipher;
        var kekId = cipher.KekId ?? throw new InvalidOperationException(DatasourceSecretCipher.UnavailableMessage);
        var blob = cipher.Encrypt(canonical, value);
        var record = new DatasourceSecretRecord(canonical, ExtractDomain(canonical), kekId, blob, _timeProvider.GetUtcNow());
        try
        {
            return store.TryInsert(record)
                ? Written(canonical, blob)
                : new PluginSecretWriteResult(PluginSecretWriteStatus.AlreadyExists, null);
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

    private PluginSecretWriteResult CreateInMemory(string canonical, byte[] value)
    {
        lock (_inMemoryETags)
        {
            if (_inMemorySecrets.ContainsKey(canonical))
            {
                return new PluginSecretWriteResult(PluginSecretWriteStatus.AlreadyExists, null);
            }

            var tag = NewInMemoryETag();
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
