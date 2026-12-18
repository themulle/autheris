using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Model;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// #1935: the <see cref="IPluginSecrets"/> of one plugin table call. Only the secret names declared for the table resolve; each reference is
/// re-checked at resolution against the plugin namespace of the table's own domain and Git source
/// (<c>datasource:{domain}:_plugin:{sourceName}:</c>), so a reference that reached the stored contract any other way (a table that is not
/// Git-managed, a tampered row) never resolves. Every failure is <see cref="PluginSecretUnavailableException"/> naming the secret name only;
/// values are resolved on demand, never cached here and never part of <see cref="ToString"/>.
/// </summary>
internal sealed class ScopedPluginSecrets : IPluginSecrets
{
    private readonly IReadOnlyDictionary<string, string> _refs;
    private readonly string? _prefix;
    private readonly IKeyVaultSecretProvider _provider;

    private ScopedPluginSecrets(IReadOnlyDictionary<string, string> refs, string? prefix, IKeyVaultSecretProvider provider)
    {
        _refs = refs;
        _prefix = prefix;
        _provider = provider;
    }

    /// <summary>The secrets of <paramref name="table"/>; <see cref="PluginSecrets.None"/> when it declares none.</summary>
    public static IPluginSecrets For(TableMetadata table, IKeyVaultSecretProvider provider)
    {
        ArgumentNullException.ThrowIfNull(table);
        ArgumentNullException.ThrowIfNull(provider);
        var refs = table.Table.HttpEndpoint?.PluginSecretRefs;
        if (refs is null || refs.Count == 0)
        {
            return PluginSecrets.None;
        }

        var copy = new Dictionary<string, string>(refs.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (name, secretRef) in refs)
        {
            copy.TryAdd(name, secretRef);
        }

        return new ScopedPluginSecrets(copy, ExecutionPrefix(table), provider);
    }

    /// <summary>The namespace a Git-managed plugin table may resolve from; null for any other table (nothing resolves).</summary>
    internal static string? ExecutionPrefix(TableMetadata table)
    {
        if (table.Table.DataSourceType != DataSourceType.HttpPlugin || !HttpApiSyncService.IsGitManaged(table))
        {
            return null;
        }

        string? source = null;
        table.Table.SourceMeta?.TryGetValue(HttpApiSyncService.ApiSourceMetaKey, out source);
        return PluginTableConfiguration.SecretPrefix(table.Identifier.Domain, source);
    }

    public IReadOnlyCollection<string> Names => (IReadOnlyCollection<string>)_refs.Keys;

    public bool Contains(string name) => name is not null && _refs.ContainsKey(name);

    public byte[] GetBytes(string name)
    {
        if (name is null || !_refs.TryGetValue(name, out var secretRef))
        {
            throw new PluginSecretUnavailableException($"Secret '{PluginSecrets.DescribeName(name)}' is not declared for this plugin table.");
        }

        if (_prefix is null || !PluginTableConfiguration.IsRefInNamespace(secretRef, _prefix, out var canonical))
        {
            throw Unavailable(name);
        }

        byte[] bytes;
        try
        {
            bytes = _provider.GetSecretBytes(canonical);
        }
        catch (Exception)
        {
            // the provider's message is not passed on: only the declared name is reported.
            throw Unavailable(name);
        }

        if (bytes is not { Length: > 0 })
        {
            throw Unavailable(name);
        }

        return bytes;
    }

    public string Get(string name) => PluginSecrets.DecodeText(GetBytes(name));

    public bool TryGet(string name, [NotNullWhen(true)] out string? value)
    {
        try
        {
            value = Get(name);
            return true;
        }
        catch (PluginSecretUnavailableException)
        {
            value = null;
            return false;
        }
    }

    public override string ToString() => $"PluginSecrets {{ Count = {_refs.Count} }}";

    private static PluginSecretUnavailableException Unavailable(string name) =>
        new($"Secret '{PluginSecrets.DescribeName(name)}' of this plugin table is not available.");
}
