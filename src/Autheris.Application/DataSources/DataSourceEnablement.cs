namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;
using Autheris.Domain.Options;

/// <summary>
/// The one decision whether a logical data source is enabled for every channel. A source is enabled if and only if it is the
/// configured default data source or it is listed in <c>DataSources:Allowlist</c> (exact, case-insensitive match; no wildcards).
/// A mapping, a catalog entry, a transport profile, a tenant list or a procedure list never enables a source. Every reader of the
/// allowlist must go through this class. Any missing or invalid input means "not enabled".
/// </summary>
public static class DataSourceEnablement
{
    /// <summary>Longest source name that is looked up; a longer name is never enabled.</summary>
    public const int MaxNameLength = 256;

    /// <summary>
    /// Decides whether <paramref name="logicalName"/> is enabled. A blank name resolves to the default data source.
    /// <paramref name="resolved"/> is the canonical spelling (the default name or the list entry), empty when denied.
    /// </summary>
    public static bool TryResolveEnabled(GatewayOptions? options, string? logicalName, out string resolved)
    {
        resolved = string.Empty;
        if (options is null)
        {
            return false;
        }

        string defaultName = options.WebSql?.DefaultDataSourceName ?? string.Empty;
        if (string.IsNullOrWhiteSpace(logicalName))
        {
            if (string.IsNullOrWhiteSpace(defaultName))
            {
                return false;
            }

            resolved = defaultName;
            return true;
        }

        if (logicalName.Length > MaxNameLength)
        {
            return false;
        }

        if (string.Equals(logicalName, defaultName, StringComparison.OrdinalIgnoreCase))
        {
            resolved = defaultName;
            return true;
        }

        var allowlist = options.DataSources?.Allowlist;
        if (allowlist is null)
        {
            return false;
        }

        foreach (var candidate in allowlist)
        {
            if (!string.IsNullOrWhiteSpace(candidate) &&
                string.Equals(candidate, logicalName, StringComparison.OrdinalIgnoreCase))
            {
                resolved = candidate;
                return true;
            }
        }

        return false;
    }

    /// <summary>True when <paramref name="logicalName"/> is enabled.</summary>
    public static bool IsEnabled(GatewayOptions? options, string? logicalName) => TryResolveEnabled(options, logicalName, out _);

    /// <summary>The enabled logical names: the default data source plus every non-blank list entry. For startup validation and reachability reports only.</summary>
    public static IReadOnlyList<string> EnabledNames(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var names = new List<string>();
        if (!string.IsNullOrWhiteSpace(options.WebSql?.DefaultDataSourceName))
        {
            names.Add(options.WebSql.DefaultDataSourceName);
        }

        if (options.DataSources?.Allowlist is { } allowlist)
        {
            foreach (var entry in allowlist)
            {
                if (!string.IsNullOrWhiteSpace(entry))
                {
                    names.Add(entry);
                }
            }
        }

        return names;
    }

    /// <summary>
    /// Checks a reloaded input. An oversize entry, a wildcard (<c>*</c> or <c>?</c>) or a blank default name makes the whole input
    /// invalid (a blank entry is not invalid: like everywhere else it enables nothing and is skipped): the caller then keeps its last good snapshot instead of dropping single entries (a partly applied list could silently
    /// remove a source the operator meant to keep). The message never contains a configured value.
    /// </summary>
    public static bool TryValidate(DataSourceEnablementSettings? settings, out string error)
    {
        error = string.Empty;
        if (settings is null)
        {
            error = "enablement settings are missing";
            return false;
        }

        if (string.IsNullOrWhiteSpace(settings.DefaultDataSourceName) || settings.DefaultDataSourceName.Length > MaxNameLength)
        {
            error = "the default data source name is blank or too long";
            return false;
        }

        foreach (var entry in settings.Allowlist ?? [])
        {
            if (entry is null || entry.Length > MaxNameLength || entry.AsSpan().IndexOfAny('*', '?') >= 0)
            {
                error = "an allowlist entry is null, too long or a wildcard";
                return false;
            }
        }

        return true;
    }

    /// <summary>The enabled logical names of already validated settings: the default data source plus every non-blank allowlist entry.</summary>
    public static IReadOnlyList<string> EnabledNames(DataSourceEnablementSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var names = new List<string>(settings.Allowlist.Count + 1) { settings.DefaultDataSourceName };
        foreach (var entry in settings.Allowlist)
        {
            if (!string.IsNullOrWhiteSpace(entry))
            {
                names.Add(entry);
            }
        }

        return names;
    }
}
