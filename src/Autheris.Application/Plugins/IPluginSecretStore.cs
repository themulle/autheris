namespace Autheris.Application.Plugins;

using System;

/// <summary>#1935: metadata of a server-managed plugin secret; never the value.</summary>
/// <param name="ETag">Opaque version of the stored value (changes with every write); null when the secret does not exist.</param>
public sealed record PluginSecretMetadata(string SecretRef, bool Exists, string? ETag, DateTimeOffset? UpdatedAt);

/// <summary>#1935: outcome of a plugin secret write.</summary>
public enum PluginSecretWriteStatus
{
    /// <summary>Created (no secret existed) or replaced (the expected version matched).</summary>
    Written,

    /// <summary>Create-only write, but the secret exists.</summary>
    AlreadyExists,

    /// <summary>Replace, but the secret is missing or its version differs from the expected one.</summary>
    PreconditionFailed
}

/// <summary>#1935: result of a plugin secret write; carries the new version only.</summary>
public sealed record PluginSecretWriteResult(PluginSecretWriteStatus Status, string? ETag);

/// <summary>
/// #1935: the server-managed plugin secrets (<c>datasource:{domain}:_pluginstore:{sourceName}:{key}</c>), stored encrypted in the governance
/// database next to the other datasource secrets. Unlike them, a plugin secret can be replaced in place with optimistic concurrency. Values
/// are write-only: nothing here returns a value.
/// </summary>
public interface IPluginSecretStore
{
    /// <summary>Whether the store can be written and read in this process (a usable key-encryption key or the Development fallback).</summary>
    bool IsAvailable { get; }

    /// <summary>The metadata of <paramref name="secretRef"/>, a canonical stored plugin reference.</summary>
    PluginSecretMetadata Describe(string secretRef);

    /// <summary>
    /// Writes <paramref name="value"/>. Without <paramref name="expectedETag"/> the write only creates; with it the write replaces the
    /// stored value only while its version equals <paramref name="expectedETag"/>.
    /// </summary>
    PluginSecretWriteResult Write(string secretRef, byte[] value, string? expectedETag);
}

/// <summary>#1935: the plugin secret store of a host whose secret provider cannot store plugin secrets: unavailable, fails closed.</summary>
public sealed class UnavailablePluginSecretStore : IPluginSecretStore
{
    public static UnavailablePluginSecretStore Instance { get; } = new();

    public bool IsAvailable => false;

    public PluginSecretMetadata Describe(string secretRef) =>
        throw new InvalidOperationException("Datasource secret storage is unavailable.");

    public PluginSecretWriteResult Write(string secretRef, byte[] value, string? expectedETag) =>
        throw new InvalidOperationException("Datasource secret storage is unavailable.");
}
