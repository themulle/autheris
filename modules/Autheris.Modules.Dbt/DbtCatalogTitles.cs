namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// Issue #1901: human titles and search terms a dbt project declares for sources, models and columns. A title comes from
/// <c>meta.autheris.display_name</c> (nested object or flat key) or <c>meta.display_name</c>; table search terms from
/// <c>meta.search_terms</c> (see <see cref="CatalogSearchTerms"/>). All manifest text is sanitized and bounded; a malformed value
/// declares nothing and never fails the sync. The title dbt applied to a table is recorded in a reserved source meta key, so a
/// later sync can tell a dbt title (follows the manifest) from a title set in Autheris (kept unless <c>updateDisplayNames</c>).
/// </summary>
internal static class DbtCatalogTitles
{
    /// <summary>Reserved <see cref="Table.SourceMeta"/> key holding the title the last sync took from the manifest.</summary>
    internal const string AppliedTitleMetaKey = "autheris.dbt_display_name";

    private const string MetaKey = "display_name";
    private const string NestedMetaKey = "autheris";
    private const int MaxNestedJsonLength = 16 * 1024;

    /// <summary>The sanitized title declared in <paramref name="meta"/>, or null when none is declared.</summary>
    internal static string? ReadDisplayName(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta is null || meta.Count == 0)
        {
            return null;
        }

        var raw = ReadNestedString(meta, MetaKey)
                  ?? (meta.TryGetValue(NestedMetaKey + "." + MetaKey, out var flatNested) ? flatNested : null)
                  ?? (meta.TryGetValue(MetaKey, out var flat) ? flat : null);
        var clean = DiscoveryTextSanitizer.SanitizeText(raw, DiscoveryTextSanitizer.MaxDisplayNameRunes);
        return string.IsNullOrWhiteSpace(clean) ? null : clean;
    }

    /// <summary>The title the last sync applied from the manifest to <paramref name="stored"/>, or null.</summary>
    internal static string? AppliedTitle(Table stored) =>
        stored.SourceMeta is { } meta && meta.TryGetValue(AppliedTitleMetaKey, out var title) && !string.IsNullOrWhiteSpace(title) ? title : null;

    /// <summary>
    /// For a table whose title a person approved: the manifest title, or the approved one when the manifest declares none. The catalog merge keeps the
    /// approved title and records the other one. Null for every other table, whose title follows the rules of the sync.
    /// </summary>
    internal static string? TitleBesideApproved(Table stored, string? manifestTitle) =>
        ReviewedCatalogTexts.Origins(stored.SourceMeta).ContainsKey(ReviewedText.DisplayName) ? manifestTitle ?? stored.DisplayName : null;

    /// <summary>
    /// <paramref name="sourceMeta"/> with the managed keys replaced: the applied dbt title (when the entry shows it) and the normalized
    /// table search terms of <paramref name="nodeMeta"/>. Null when nothing remains.
    /// </summary>
    internal static IReadOnlyDictionary<string, string>? WithManagedKeys(
        IReadOnlyDictionary<string, string>? sourceMeta,
        string? appliedTitle,
        IReadOnlyDictionary<string, string> nodeMeta)
    {
        var searchTerms = CatalogSearchTerms.Serialize(CatalogSearchTerms.FromMeta(nodeMeta));
        var hasManaged = sourceMeta is not null &&
                         (sourceMeta.ContainsKey(AppliedTitleMetaKey) || sourceMeta.ContainsKey(CatalogSearchTerms.TableMetaKey));
        if (!hasManaged && appliedTitle is null && searchTerms is null)
        {
            return sourceMeta;
        }

        var merged = sourceMeta is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(sourceMeta, StringComparer.OrdinalIgnoreCase);
        merged.Remove(AppliedTitleMetaKey);
        merged.Remove(CatalogSearchTerms.TableMetaKey);
        if (appliedTitle is not null)
        {
            merged[AppliedTitleMetaKey] = appliedTitle;
        }

        if (searchTerms is not null)
        {
            merged[CatalogSearchTerms.TableMetaKey] = searchTerms;
        }

        return merged.Count > 0 ? merged : null;
    }

    /// <summary>
    /// The display name of an existing column after a sync. The manifest title replaces the stored one when the stored one is empty or
    /// is the title the manifest gave before (kept in the stored column meta), or when <paramref name="force"/> is set; a removed
    /// manifest title clears a stored title that came from it. A title set in Autheris stays.
    /// </summary>
    internal static string? SyncColumnDisplayName(TableColumn stored, DbtColumnDefinition? incoming, bool force)
    {
        ArgumentNullException.ThrowIfNull(stored);
        if (incoming is null)
        {
            return stored.DisplayName;
        }

        var title = ReadDisplayName(incoming.Meta);
        if (ReviewedCatalogTexts.Origins(stored.Meta).ContainsKey(ReviewedText.DisplayName))
        {
            return title ?? stored.DisplayName;
        }

        var previous = ReadDisplayName(stored.Meta);
        var fromManifest = previous is not null && string.Equals(stored.DisplayName, previous, StringComparison.Ordinal);
        if (title is not null)
        {
            return force || string.IsNullOrWhiteSpace(stored.DisplayName) || fromManifest ? title : stored.DisplayName;
        }

        return fromManifest ? null : stored.DisplayName;
    }

    private static string? ReadNestedString(IReadOnlyDictionary<string, string> meta, string property)
    {
        if (!meta.TryGetValue(NestedMetaKey, out var json) || string.IsNullOrWhiteSpace(json) || json.Length > MaxNestedJsonLength)
        {
            return null;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty(property, out var value) &&
                   value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
