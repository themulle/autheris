namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Model;

/// <summary>
/// Search terms a table or column declares (dbt <c>meta.search_terms</c>, also <c>meta.autheris.search_terms</c>): extra words and
/// synonyms a project gives one dataset so it is found by them. Untrusted manifest text, so every term is sanitized and the list is
/// bounded like other catalog text (<see cref="DiscoveryTextSanitizer"/> limits). A table keeps its normalized terms in the reserved
/// source meta key <see cref="TableMetaKey"/> (never displayed); a column keeps them in its own meta.
/// </summary>
public static class CatalogSearchTerms
{
    /// <summary>Reserved <see cref="Table.SourceMeta"/> key holding the normalized table search terms as a JSON array.</summary>
    public const string TableMetaKey = "autheris.search_terms";

    /// <summary>The meta key of a dbt node or column that declares search terms.</summary>
    public const string MetaKey = "search_terms";

    /// <summary>Most terms kept per table or column.</summary>
    public const int MaxTerms = DiscoveryTextSanitizer.MaxTagCount;

    /// <summary>Longest term in runes; longer terms are cut on a rune boundary.</summary>
    public const int MaxTermRunes = DiscoveryTextSanitizer.MaxTagRunes;

    /// <summary>Longest list in runes (all terms together); further terms are dropped.</summary>
    public const int MaxTotalRunes = DiscoveryTextSanitizer.MaxSourceMetaValueRunes;

    /// <summary>Longest raw meta value that is parsed at all; a larger value is ignored.</summary>
    public const int MaxRawLength = DiscoveryTextSanitizer.MaxSourceMetaJsonBytes;

    private const string NestedMetaKey = "autheris";

    /// <summary>The normalized search terms a table carries (empty when none).</summary>
    public static IReadOnlyList<string> OfTable(Table table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.SourceMeta is { } meta && meta.TryGetValue(TableMetaKey, out var raw) ? Parse(raw) : [];
    }

    /// <summary>The normalized search terms declared in a column meta (empty when none).</summary>
    public static IReadOnlyList<string> OfColumn(TableColumn column)
    {
        ArgumentNullException.ThrowIfNull(column);
        return FromMeta(column.Meta);
    }

    /// <summary>
    /// The normalized search terms declared in a dbt meta dictionary: <c>autheris.search_terms</c> (flat key, then nested object) wins over
    /// <c>search_terms</c>. A JSON array of strings or a single string; anything else declares no terms.
    /// </summary>
    public static IReadOnlyList<string> FromMeta(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta is null || meta.Count == 0)
        {
            return [];
        }

        // The flat key is also where an approved proposal keeps the terms of a column, so it is read before the nested object of the manifest.
        if (meta.TryGetValue(NestedMetaKey + "." + MetaKey, out var flatNested))
        {
            return Parse(flatNested);
        }

        if (TryReadNested(meta, MetaKey, out var nested))
        {
            return nested;
        }

        return meta.TryGetValue(MetaKey, out var raw) ? Parse(raw) : [];
    }

    /// <summary>The JSON array stored under <see cref="TableMetaKey"/> for <paramref name="terms"/>, or null when there are none.</summary>
    public static string? Serialize(IReadOnlyList<string> terms)
    {
        ArgumentNullException.ThrowIfNull(terms);
        return terms.Count == 0 ? null : JsonSerializer.Serialize(terms);
    }

    /// <summary>Parses a raw meta value (JSON array of strings, or plain text as one term; an object declares nothing) into normalized terms.</summary>
    public static IReadOnlyList<string> Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > MaxRawLength)
        {
            return [];
        }

        var trimmed = raw.Trim();
        if (trimmed[0] == '{')
        {
            return [];
        }

        if (trimmed[0] != '[')
        {
            return Normalize([trimmed]);
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            return FromElement(doc.RootElement);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>Sanitizes, de-duplicates and bounds <paramref name="terms"/>.</summary>
    public static IReadOnlyList<string> Normalize(IEnumerable<string?> terms)
    {
        ArgumentNullException.ThrowIfNull(terms);
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var totalRunes = 0;
        foreach (var term in terms)
        {
            if (result.Count >= MaxTerms)
            {
                break;
            }

            var clean = DiscoveryTextSanitizer.SanitizeText(term, MaxTermRunes, allowNewlinesAndTabs: false);
            if (string.IsNullOrEmpty(clean) || !seen.Add(clean))
            {
                continue;
            }

            var runes = 0;
            foreach (var _ in clean.EnumerateRunes())
            {
                runes++;
            }

            if (totalRunes + runes > MaxTotalRunes)
            {
                break;
            }

            totalRunes += runes;
            result.Add(clean);
        }

        return result;
    }

    private static IReadOnlyList<string> FromElement(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                return Normalize([element.GetString()]);
            case JsonValueKind.Array:
                var values = new List<string?>();
                foreach (var item in element.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        values.Add(item.GetString());
                    }

                    if (values.Count >= MaxTerms * 2)
                    {
                        break;
                    }
                }

                return Normalize(values);
            default:
                return [];
        }
    }

    private static bool TryReadNested(IReadOnlyDictionary<string, string> meta, string property, out IReadOnlyList<string> terms)
    {
        terms = [];
        if (!meta.TryGetValue(NestedMetaKey, out var json) || string.IsNullOrWhiteSpace(json) || json.Length > MaxRawLength * 4)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty(property, out var value))
            {
                return false;
            }

            terms = FromElement(value);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
