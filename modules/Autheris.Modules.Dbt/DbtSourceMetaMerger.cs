namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Inherits recognized source-wide governance meta keys underneath table-level <c>meta</c> with fail-closed merging,
/// while keeping table-specific keys uninherited and producing a bounded, sanitized descriptive <c>SourceMeta</c> for catalog display.
/// </summary>
internal static class DbtSourceMetaMerger
{
    private const int MaxNestedAutherisJsonBytes = 16 * 1024;

    /// <summary>True for null, a text, and a list of column names or of lists of column names.</summary>
    public static bool IsColumnGroupDeclaration(JsonElement value) =>
        value.ValueKind is JsonValueKind.Null or JsonValueKind.String
        || (value.ValueKind == JsonValueKind.Array && value.EnumerateArray().All(static group =>
            group.ValueKind == JsonValueKind.String
            || (group.ValueKind == JsonValueKind.Array && group.EnumerateArray().All(static column => column.ValueKind == JsonValueKind.String))));

    public static string? SanitizeSourceDescription(string? sourceDescription) =>
        DiscoveryTextSanitizer.SanitizeSourceDescription(sourceDescription);

    public static IReadOnlyDictionary<string, string>? BuildDisplaySourceMeta(IReadOnlyDictionary<string, string>? sourceMeta) =>
        DiscoveryTextSanitizer.SanitizeSourceMeta(sourceMeta);

    public static DbtModelDefinition ApplySourceGovernanceDefaults(DbtModelDefinition model, ICollection<string>? warnings)
    {
        ArgumentNullException.ThrowIfNull(model);
        if (!string.Equals(model.Materialization, "source", StringComparison.OrdinalIgnoreCase) ||
            model.SourceMeta is not { Count: > 0 } sourceMeta)
        {
            return model;
        }

        var merged = new Dictionary<string, string>(model.Meta, StringComparer.OrdinalIgnoreCase);

        InheritStringDefault(merged, sourceMeta, "owner");
        InheritStringDefault(merged, sourceMeta, "owner_email");
        InheritStringDefault(merged, sourceMeta, "rls_filter");
        MergeRequiredFilterColumns(merged, model.Meta, sourceMeta);
        MergeRequiredFilterColumnGroups(merged, model.Meta, sourceMeta, model.Name, warnings);
        MergeMinGroupSize(merged, model.Meta, sourceMeta, model.Name, warnings);
        MergeNonPersonal(merged, model.Meta, sourceMeta, model.Name, warnings);
        MergeObjectKind(merged, model.Meta, sourceMeta);

        return model with { Meta = merged };
    }

    internal static ImmutableArray<string>? ParseMetaRequiredFilterColumns(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta is null)
        {
            return null;
        }

        if (!meta.TryGetValue("required_filter_columns", out var val) &&
            !meta.TryGetValue("requiredFilterColumns", out val))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(val))
        {
            return ImmutableArray<string>.Empty;
        }

        try
        {
            using var doc = JsonDocument.Parse(val);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>();
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var s = el.ValueKind == JsonValueKind.String ? el.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(s))
                    {
                        list.Add(s);
                    }
                }

                return list.ToImmutableArray();
            }
        }
        catch (JsonException)
        {
            // fallback to comma-separated
        }

        var parts = val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.ToImmutableArray();
    }

    /// <summary>
    /// true when the key is present but cannot be read as groups (JSON that is not valid, or neither a list nor a comma list): the requirement
    /// is then not applied, which the caller reports as a finding instead of treating it as "no requirement".
    /// </summary>
    internal static bool IsMalformedRequiredFilterColumnGroups(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta is null ||
            (!meta.TryGetValue("required_filter_column_groups", out var val) && !meta.TryGetValue("requiredFilterColumnGroups", out val)) ||
            string.IsNullOrWhiteSpace(val))
        {
            return false;
        }

        var trimmed = val.TrimStart();
        if (!trimmed.StartsWith('[') && !trimmed.StartsWith('{'))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(val);
            return doc.RootElement.ValueKind != JsonValueKind.Array;
        }
        catch (JsonException)
        {
            return true;
        }
    }

    internal static ImmutableArray<ImmutableArray<string>>? ParseMetaRequiredFilterColumnGroups(IReadOnlyDictionary<string, string>? meta)
    {
        if (meta is null)
        {
            return null;
        }

        if (!meta.TryGetValue("required_filter_column_groups", out var val) &&
            !meta.TryGetValue("requiredFilterColumnGroups", out val))
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(val))
        {
            return ImmutableArray<ImmutableArray<string>>.Empty;
        }

        try
        {
            using var doc = JsonDocument.Parse(val);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                var outer = new List<ImmutableArray<string>>();
                var flat = new List<string>();
                foreach (var groupEl in doc.RootElement.EnumerateArray())
                {
                    if (groupEl.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(groupEl.GetString()))
                    {
                        // A flat list of column names is one group.
                        flat.Add(groupEl.GetString()!.Trim());
                    }
                    else if (groupEl.ValueKind == JsonValueKind.Array)
                    {
                        var inner = new List<string>();
                        foreach (var el in groupEl.EnumerateArray())
                        {
                            var s = el.ValueKind == JsonValueKind.String ? el.GetString() : null;
                            if (!string.IsNullOrWhiteSpace(s))
                            {
                                inner.Add(s);
                            }
                        }

                        outer.Add(inner.ToImmutableArray());
                    }
                }

                if (flat.Count > 0)
                {
                    outer.Add(flat.ToImmutableArray());
                }

                return outer.ToImmutableArray();
            }
        }
        catch (JsonException)
        {
            // Not JSON: a comma list, as for required_filter_columns, is one group.
            var parts = val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length > 0 && !val.TrimStart().StartsWith('[') && !val.TrimStart().StartsWith('{'))
            {
                return ImmutableArray.Create(parts.ToImmutableArray());
            }
        }

        return ImmutableArray<ImmutableArray<string>>.Empty;
    }

    private static void InheritStringDefault(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> sourceMeta,
        string key)
    {
        if ((!merged.TryGetValue(key, out var tableVal) || string.IsNullOrWhiteSpace(tableVal)) &&
            sourceMeta.TryGetValue(key, out var srcVal) &&
            !string.IsNullOrWhiteSpace(srcVal))
        {
            merged[key] = srcVal;
        }
    }

    private static void MergeRequiredFilterColumns(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> tableMeta,
        IReadOnlyDictionary<string, string> sourceMeta)
    {
        var srcCols = ParseMetaRequiredFilterColumns(sourceMeta);
        if (srcCols is null)
        {
            return;
        }

        var tblCols = ParseMetaRequiredFilterColumns(tableMeta);
        var union = tblCols is { } tCols
            ? CatalogGovernanceRatchet.UnionRequiredFilterColumns(srcCols.Value, tCols)
            : srcCols.Value;

        merged.Remove("requiredFilterColumns");
        merged["required_filter_columns"] = union.Length > 0 ? JsonSerializer.Serialize(union) : "[]";
    }

    private static void MergeRequiredFilterColumnGroups(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> tableMeta,
        IReadOnlyDictionary<string, string> sourceMeta,
        string modelName,
        ICollection<string>? warnings)
    {
        var srcGroups = ParseMetaRequiredFilterColumnGroups(sourceMeta);
        if (srcGroups is null)
        {
            return;
        }

        var tblGroups = ParseMetaRequiredFilterColumnGroups(tableMeta);
        ImmutableArray<ImmutableArray<string>> union;
        if (tblGroups is { } tGroups)
        {
            union = CatalogGovernanceRatchet.UnionRequiredFilterColumnGroups(srcGroups.Value, tGroups, out var suppressed);
            if (suppressed.Count > 0)
            {
                AddWarning(warnings, $"Source '{DbtIdentifierSanitizer.ForLog(modelName)}': suppressed table meta required_filter_column_groups relaxation(s) beneath source_meta (SOURCE_FILTER_GROUP_RELAXATION_SUPPRESSED).");
            }
        }
        else
        {
            union = srcGroups.Value;
        }

        merged.Remove("requiredFilterColumnGroups");
        merged["required_filter_column_groups"] = union.Length > 0
            ? JsonSerializer.Serialize(union.Select(static g => g.ToArray()).ToArray())
            : "[]";
    }

    private static void MergeMinGroupSize(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> tableMeta,
        IReadOnlyDictionary<string, string> sourceMeta,
        string modelName,
        ICollection<string>? warnings)
    {
        var (hasSrc, rawSrc) = ExtractAutherisKey(sourceMeta, "autheris.min_group_size", "min_group_size", "minGroupSize");
        if (!hasSrc)
        {
            return;
        }

        var (hasTbl, rawTbl) = ExtractAutherisKey(tableMeta, "autheris.min_group_size", "min_group_size", "minGroupSize");
        int? srcParsed = null;
        var srcValid = rawSrc is not null && CatalogMinGroupSizeRules.TryParseMinGroupSize(rawSrc, out srcParsed, out _, allowNone: false) && srcParsed.HasValue;

        int? tblParsed = null;
        var tblValid = hasTbl && rawTbl is not null && CatalogMinGroupSizeRules.TryParseMinGroupSize(rawTbl, out tblParsed, out _, allowNone: false) && tblParsed.HasValue;

        if (srcValid && tblValid)
        {
            merged["autheris.min_group_size"] = Math.Max(srcParsed!.Value, tblParsed!.Value).ToString(CultureInfo.InvariantCulture);
            return;
        }

        if (srcValid)
        {
            merged["autheris.min_group_size"] = srcParsed!.Value.ToString(CultureInfo.InvariantCulture);
            if (hasTbl)
            {
                AddWarning(warnings, $"Source '{DbtIdentifierSanitizer.ForLog(modelName)}': invalid table autheris.min_group_size ignored (SOURCE_MIN_GROUP_SIZE_KEPT).");
            }

            return;
        }

        if (tblValid)
        {
            AddWarning(warnings, $"Source '{DbtIdentifierSanitizer.ForLog(modelName)}': invalid source_meta autheris.min_group_size ignored (SOURCE_MIN_GROUP_SIZE_INVALID).");
            return;
        }

        if (!hasTbl && rawSrc is not null)
        {
            merged["autheris.min_group_size"] = rawSrc;
        }
    }

    private static void MergeNonPersonal(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> tableMeta,
        IReadOnlyDictionary<string, string> sourceMeta,
        string modelName,
        ICollection<string>? warnings)
    {
        var (hasSrc, rawSrc) = ExtractAutherisKey(sourceMeta, "autheris.non_personal", "non_personal", "nonPersonal");
        if (!hasSrc)
        {
            return;
        }

        var (hasTbl, rawTbl) = ExtractAutherisKey(tableMeta, "autheris.non_personal", "non_personal", "nonPersonal");
        var srcValid = CatalogMinGroupSizeRules.TryParseNonPersonal(rawSrc, out var srcParsed) && srcParsed.HasValue;
        bool? tblParsed = null;
        var tblValid = hasTbl && CatalogMinGroupSizeRules.TryParseNonPersonal(rawTbl, out tblParsed) && tblParsed.HasValue;

        if ((srcValid && srcParsed == false) || (tblValid && tblParsed == false))
        {
            merged["autheris.non_personal"] = "false";
            return;
        }

        if (!srcValid && tblValid && tblParsed == true)
        {
            merged["autheris.non_personal"] = "false";
            AddWarning(warnings, $"Source '{DbtIdentifierSanitizer.ForLog(modelName)}': invalid source_meta autheris.non_personal forced to false (SOURCE_NON_PERSONAL_INVALID).");
            return;
        }

        if (!hasTbl && rawSrc is not null)
        {
            merged["autheris.non_personal"] = rawSrc;
        }
    }

    private static void MergeObjectKind(
        Dictionary<string, string> merged,
        IReadOnlyDictionary<string, string> tableMeta,
        IReadOnlyDictionary<string, string> sourceMeta)
    {
        var (hasTbl, rawTbl) = ExtractAutherisKey(tableMeta, DbtObjectKindResolver.MetaKey, "object_kind", "objectKind");
        if (hasTbl && !string.IsNullOrWhiteSpace(rawTbl))
        {
            return;
        }

        var (hasSrc, rawSrc) = ExtractAutherisKey(sourceMeta, DbtObjectKindResolver.MetaKey, "object_kind", "objectKind");
        if (hasSrc && !string.IsNullOrWhiteSpace(rawSrc))
        {
            merged[DbtObjectKindResolver.MetaKey] = rawSrc;
        }
    }

    private static (bool HasKey, string? RawValue) ExtractAutherisKey(
        IReadOnlyDictionary<string, string> meta,
        string flatKey,
        string nestedSnakeKey,
        string nestedCamelKey)
    {
        if (meta.TryGetValue(flatKey, out var flat))
        {
            return (true, flat);
        }

        if (meta.TryGetValue("autheris", out var autherisJson) &&
            !string.IsNullOrWhiteSpace(autherisJson) &&
            autherisJson.Length <= MaxNestedAutherisJsonBytes)
        {
            try
            {
                using var doc = JsonDocument.Parse(autherisJson);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    if (doc.RootElement.TryGetProperty(nestedSnakeKey, out var snakeProp))
                    {
                        return (true, snakeProp.ValueKind == JsonValueKind.Null ? null : JsonValueText.From(snakeProp));
                    }

                    if (doc.RootElement.TryGetProperty(nestedCamelKey, out var camelProp))
                    {
                        return (true, camelProp.ValueKind == JsonValueKind.Null ? null : JsonValueText.From(camelProp));
                    }
                }
            }
            catch (JsonException)
            {
                // malformed nested autheris json
            }
        }

        return (false, null);
    }

    private static void AddWarning(ICollection<string>? warnings, string message)
    {
        if (warnings is not null && !warnings.Contains(message))
        {
            warnings.Add(message);
        }
    }
}
