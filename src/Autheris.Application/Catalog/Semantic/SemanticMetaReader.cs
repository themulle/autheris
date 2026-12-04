namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>
/// Shared parser and validator for structured semantic metadata fields (<c>group</c>, <c>format</c>, <c>synonyms</c>,
/// <c>hierarchy</c>, <c>level</c>, <c>short_label</c>, <c>filter_text</c>) across dbt semantic manifests and metric views.
/// </summary>
public static class SemanticMetaReader
{
    public const int MaxSynonyms = 10;
    public const int MaxMetadataStringLength = 512;

    public static bool TryParseGroup(JsonElement elem, out IReadOnlyList<string>? group)
    {
        if (elem.ValueKind == JsonValueKind.String)
        {
            return TryParseGroupString(elem.GetString(), out group);
        }

        if (elem.ValueKind == JsonValueKind.Array)
        {
            var list = new List<string>();
            foreach (var item in elem.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                {
                    group = null;
                    return false;
                }

                var val = item.GetString()?.Trim();
                if (string.IsNullOrEmpty(val) || val.Length > MaxMetadataStringLength)
                {
                    group = null;
                    return false;
                }

                list.Add(val);
            }

            if (list.Count == 0)
            {
                group = null;
                return false;
            }

            group = list;
            return true;
        }

        group = null;
        return false;
    }

    public static bool TryParseGroupString(string? raw, out IReadOnlyList<string>? group)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            group = null;
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    return TryParseGroup(doc.RootElement, out group);
                }
            }
            catch (JsonException)
            {
                group = null;
                return false;
            }
        }

        var parts = trimmed
            .Split('/', StringSplitOptions.TrimEntries)
            .ToArray();
        if (parts.Length == 0 || parts.Any(static p => p.Length == 0 || p.Length > MaxMetadataStringLength))
        {
            group = null;
            return false;
        }

        group = parts;
        return true;
    }

    public static bool TryParseFormat(JsonElement elem, out DbtMetricFormat? format)
    {
        if (elem.ValueKind == JsonValueKind.String)
        {
            return TryParseFormatString(elem.GetString(), out format);
        }

        if (elem.ValueKind != JsonValueKind.Object)
        {
            format = null;
            return false;
        }

        if (!TryGetStringProperty(elem, "type", out var rawType) ||
            string.IsNullOrWhiteSpace(rawType))
        {
            format = null;
            return false;
        }

        var normalizedType = rawType.Trim().ToLowerInvariant();
        if (normalizedType is not ("number" or "currency" or "percentage"))
        {
            format = null;
            return false;
        }

        string? currencyCode = null;
        if (TryGetOptionalProperty(elem, out var ccElem, "currency_code", "currencyCode"))
        {
            if (ccElem.ValueKind != JsonValueKind.Null)
            {
                if (ccElem.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(ccElem.GetString()) ||
                    ccElem.GetString()!.Trim().Length > 16)
                {
                    format = null;
                    return false;
                }

                currencyCode = ccElem.GetString()!.Trim();
            }
        }

        int? decimalPlaces = null;
        if (TryGetOptionalProperty(elem, out var dpElem, "decimal_places", "decimalPlaces"))
        {
            if (dpElem.ValueKind != JsonValueKind.Null)
            {
                if (dpElem.ValueKind != JsonValueKind.Number ||
                    !dpElem.TryGetInt32(out var dpVal) ||
                    dpVal < 0 || dpVal > 18)
                {
                    format = null;
                    return false;
                }

                decimalPlaces = dpVal;
            }
        }

        string? abbreviation = null;
        if (TryGetOptionalProperty(elem, out var abbrElem, "abbreviation"))
        {
            if (abbrElem.ValueKind != JsonValueKind.Null)
            {
                if (abbrElem.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(abbrElem.GetString()) ||
                    abbrElem.GetString()!.Trim().Length > 32)
                {
                    format = null;
                    return false;
                }

                abbreviation = abbrElem.GetString()!.Trim().ToLowerInvariant();
            }
        }

        format = new DbtMetricFormat(normalizedType, currencyCode, decimalPlaces, abbreviation);
        return true;
    }

    public static bool TryParseFormatString(string? raw, out DbtMetricFormat? format)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            format = null;
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("{", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                return TryParseFormat(doc.RootElement, out format);
            }
            catch (JsonException)
            {
                format = null;
                return false;
            }
        }

        var normalized = trimmed.ToLowerInvariant();
        if (normalized is "number" or "currency" or "percentage")
        {
            format = new DbtMetricFormat(normalized);
            return true;
        }

        format = null;
        return false;
    }

    public static bool TryParseSynonyms(
        JsonElement elem,
        out IReadOnlyList<string>? synonyms,
        out bool exceededLimit)
    {
        exceededLimit = false;
        if (elem.ValueKind != JsonValueKind.Array)
        {
            synonyms = null;
            return false;
        }

        var items = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in elem.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.String)
            {
                synonyms = null;
                return false;
            }

            var val = entry.GetString()?.Trim();
            if (string.IsNullOrEmpty(val) || val.Length > MaxMetadataStringLength)
            {
                synonyms = null;
                return false;
            }

            if (seen.Add(val))
            {
                items.Add(val);
            }
        }

        if (items.Count > MaxSynonyms)
        {
            exceededLimit = true;
            synonyms = items.Take(MaxSynonyms).ToList();
            return false;
        }

        synonyms = items.Count > 0 ? items : [];
        return true;
    }

    public static bool TryParseSynonymsString(string? raw, out IReadOnlyList<string>? synonyms, out bool exceededLimit)
    {
        exceededLimit = false;
        if (string.IsNullOrWhiteSpace(raw))
        {
            synonyms = null;
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                return TryParseSynonyms(doc.RootElement, out synonyms, out exceededLimit);
            }
            catch (JsonException)
            {
                synonyms = null;
                return false;
            }
        }

        var split = trimmed.Split(',', StringSplitOptions.TrimEntries);
        if (split.Any(static s => s.Length == 0 || s.Length > MaxMetadataStringLength))
        {
            synonyms = null;
            return false;
        }

        var deduped = split.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (deduped.Count > MaxSynonyms)
        {
            exceededLimit = true;
            synonyms = deduped.Take(MaxSynonyms).ToList();
            return false;
        }

        synonyms = deduped;
        return true;
    }

    public static bool TryParseLevel(JsonElement elem, out int? level)
    {
        if (elem.ValueKind == JsonValueKind.Number && elem.TryGetInt32(out var val) && val >= 0)
        {
            level = val;
            return true;
        }

        if (elem.ValueKind == JsonValueKind.String &&
            int.TryParse(elem.GetString()?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) &&
            parsed >= 0)
        {
            level = parsed;
            return true;
        }

        level = null;
        return false;
    }

    public static DiscoverySemanticFormat? ToDiscoveryFormat(DbtMetricFormat? format) =>
        format is null
            ? null
            : new DiscoverySemanticFormat(format.Type, format.CurrencyCode, format.DecimalPlaces, format.Abbreviation);

    public static IReadOnlyList<DiscoverySemanticHierarchy>? BuildHierarchies(IEnumerable<DiscoverySemanticDimension> dimensions)
    {
        var grouped = new Dictionary<string, List<(int Order, int? Level, string Name)>>(StringComparer.OrdinalIgnoreCase);
        int idx = 0;
        foreach (var dim in dimensions)
        {
            if (string.IsNullOrWhiteSpace(dim.Hierarchy))
            {
                idx++;
                continue;
            }

            var key = dim.Hierarchy.Trim();
            if (!grouped.TryGetValue(key, out var list))
            {
                list = [];
                grouped[key] = list;
            }

            list.Add((idx++, dim.Level, dim.Name));
        }

        if (grouped.Count == 0)
        {
            return null;
        }

        return grouped
            .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(static kv =>
            {
                var orderedLevels = kv.Value
                    .OrderBy(static x => x.Level ?? int.MaxValue)
                    .ThenBy(static x => x.Order)
                    .Select(static x => x.Name)
                    .ToList();
                return new DiscoverySemanticHierarchy(kv.Key, Label: kv.Key, Levels: orderedLevels);
            })
            .ToList();
    }

    private static bool TryGetOptionalProperty(JsonElement obj, out JsonElement value, params string[] names)
    {
        foreach (var n in names)
        {
            if (obj.TryGetProperty(n, out value))
            {
                return true;
            }
        }

        value = default;
        return false;
    }

    private static bool TryGetStringProperty(JsonElement obj, string name, out string? value)
    {
        if (obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            value = prop.GetString();
            return true;
        }

        value = null;
        return false;
    }
}
