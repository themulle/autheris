using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.SqlClient;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// Issue #1825: one <see cref="ManagedNtlmSspiContextProvider"/> per SQL Server source configuration (process-wide).
/// </summary>
/// <remarks>
/// SqlClient keeps the provider in the pool key and compares it by reference, so a provider per open gives every open its own pool group:
/// no pooling, a full NTLM login per open, and one idle pool per open until SqlClient prunes it. Handing out the same instance for the same
/// configuration restores one pool per source. Sharing is only safe while the logins of one instance never overlap, because SqlClient keeps
/// per-login state in the provider (see the concurrency contract on <see cref="ManagedNtlmSspiContextProvider"/>): pooled growth is
/// serialized by SqlClient, connection resiliency is turned off for these sources, and non-pooled sources never use this cache.
/// <para>
/// A slot is the prepared connection string plus everything of the credential identity except the password (domain, user, SPN override,
/// package, channel binding setting). The cached instance is reused only while its full identity (including the password) matches; a rotated
/// password replaces the slot's provider, which gives a new pool. A replaced or invalidated provider is never disposed: SqlClient may still
/// hold it in a pool key or use it for a running login, and it holds no state beyond its live negotiations.
/// </para>
/// </remarks>
internal sealed class ManagedNtlmProviderCache
{
    /// <summary>The process-wide cache used by <see cref="SqlServerWindowsAuthConfigurator"/>.</summary>
    public static readonly ManagedNtlmProviderCache Shared = new();

    private readonly ConcurrentDictionary<string, ManagedNtlmSspiContextProvider> _providers = new(StringComparer.Ordinal);

    /// <summary>Number of cached providers (one per configuration slot).</summary>
    public int Count => _providers.Count;

    /// <summary>
    /// The cached provider of the configuration, or a new one when the slot is empty, holds a different identity (rotated secret) or a
    /// disposed provider.
    /// </summary>
    public ManagedNtlmSspiContextProvider GetOrCreate(
        string connectionString,
        NetworkCredential credential,
        string? targetSpnOverride,
        string package,
        bool disableChannelBinding)
    {
        ArgumentNullException.ThrowIfNull(connectionString);
        ArgumentNullException.ThrowIfNull(credential);
        var slot = SlotOf(connectionString, credential, targetSpnOverride, package, disableChannelBinding);
        var identity = ManagedNtlmSspiContextProvider.IdentityOf(credential, targetSpnOverride, package, disableChannelBinding);
        ManagedNtlmSspiContextProvider? created = null;
        while (true)
        {
            if (_providers.TryGetValue(slot, out var cached))
            {
                if (!cached.IsDisposed && string.Equals(cached.Identity, identity, StringComparison.Ordinal))
                {
                    return cached;
                }

                created ??= Create(credential, targetSpnOverride, package, disableChannelBinding);
                if (_providers.TryUpdate(slot, created, cached))
                {
                    return created;
                }

                continue;
            }

            created ??= Create(credential, targetSpnOverride, package, disableChannelBinding);
            if (_providers.TryAdd(slot, created))
            {
                return created;
            }
        }
    }

    /// <summary>
    /// The managed NTLM provider of one open. A pooled source shares the cached provider of its configuration, because SqlClient's pool
    /// key compares the provider by reference. Without pooling (<paramref name="pooledConnectionString"/> is null, e.g. <c>Pooling=false</c>)
    /// every open is a login outside the pool's serialized growth, so it gets its own provider: a shared one would run concurrent logins.
    /// </summary>
    internal static ManagedNtlmSspiContextProvider ForOpen(
        string? pooledConnectionString, NetworkCredential credential, string? targetSpnOverride, bool disableChannelBinding) =>
        pooledConnectionString is null
            ? Create(credential, targetSpnOverride, "NTLM", disableChannelBinding)
            : Shared.GetOrCreate(pooledConnectionString, credential, targetSpnOverride, "NTLM", disableChannelBinding);

    /// <summary>
    /// Sets <c>ConnectRetryCount=0</c> when <paramref name="provider"/> is a managed NTLM provider (overriding a configured value). A
    /// connection resiliency reconnect replaces the connection outside SqlClient's serialized pool growth, which would be a second login
    /// running on the shared provider at the same time. A broken session fails instead and the pool replaces it through the serialized path.
    /// Other providers (SqlClient's own, one per connection) keep the configured resiliency.
    /// </summary>
    internal static void DisableConnectionResiliency(SqlConnectionStringBuilder builder, SspiContextProvider? provider)
    {
        if (provider is ManagedNtlmSspiContextProvider)
        {
            builder.ConnectRetryCount = 0;
        }
    }

    private static ManagedNtlmSspiContextProvider Create(NetworkCredential credential, string? targetSpnOverride, string package, bool disableChannelBinding) =>
        new(credential, targetSpnOverride, package, disableChannelBinding: disableChannelBinding);

    /// <summary>
    /// Drops <paramref name="provider"/> from its slot if it is still the cached instance (after an SSPI failure cleared its pool), so the
    /// next open builds a fresh provider. Returns false when the slot already holds another provider.
    /// </summary>
    public bool Invalidate(ManagedNtlmSspiContextProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        foreach (var entry in _providers)
        {
            if (ReferenceEquals(entry.Value, provider))
            {
                return _providers.TryRemove(entry);
            }
        }

        return false;
    }

    private static string SlotOf(string connectionString, NetworkCredential credential, string? targetSpnOverride, string package, bool disableChannelBinding) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\u001f',
            connectionString, credential.Domain, credential.UserName, targetSpnOverride, package, disableChannelBinding ? "no-cb" : "cb"))));
}
