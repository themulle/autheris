namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Common;

internal readonly record struct DbtSourceMetadata(
    string? SourceName,
    string? SourceDescription,
    IReadOnlyDictionary<string, string>? SourceMeta);

/// <summary>
/// Reads <c>source_name</c>, <c>source_description</c>, and <c>source_meta</c> (with <c>config.meta</c> fallback)
/// from dbt manifest <c>sources</c> entries, enforcing bounded caps and emitting reason-coded warnings free of manifest free text.
/// </summary>
internal static class DbtSourceMetadataReader
{
    internal const int MaxSourceNameLength = DbtIdentifierSanitizer.MaxIdentifierLength;
    internal const int MaxSourceDescriptionRunes = DiscoveryTextSanitizer.MaxSourceDescriptionRunes;
    internal const int MaxRawSourceMetaKeys = 64;
    internal const int MaxRawSourceMetaKeyRunes = DiscoveryTextSanitizer.MaxSourceMetaKeyRunes;
    internal const int MaxRawSourceMetaValueRunes = 4096;
    internal const int MaxRawSourceMetaBytes = 32 * 1024;

    public static DbtSourceMetadata Read(JsonElement srcNode, string uniqueId, RelationCollector warnings)
    {
        JsonElement? sourceNameProp = srcNode.TryGetProperty("source_name", out var sn) ? sn : null;
        JsonElement? sourceDescriptionProp = srcNode.TryGetProperty("source_description", out var sd) ? sd : null;
        JsonElement? sourceMetaProp = srcNode.TryGetProperty("source_meta", out var sm) ? sm : null;
        JsonElement? configSourceMetaProp = null;
        JsonElement? configMetaProp = null;
        if (srcNode.TryGetProperty("config", out var cfg) && cfg.ValueKind == JsonValueKind.Object)
        {
            if (cfg.TryGetProperty("source_meta", out var csm))
            {
                configSourceMetaProp = csm;
            }

            if (cfg.TryGetProperty("meta", out var cm))
            {
                configMetaProp = cm;
            }
        }

        return Read(sourceNameProp, sourceDescriptionProp, sourceMetaProp, configSourceMetaProp, configMetaProp, uniqueId, warnings);
    }

    public static DbtSourceMetadata Read(
        JsonElement? sourceNameProp,
        JsonElement? sourceDescriptionProp,
        JsonElement? sourceMetaProp,
        JsonElement? configSourceMetaProp,
        JsonElement? configMetaProp,
        string uniqueId,
        RelationCollector warnings)
    {
        var safeId = DbtIdentifierSanitizer.ForLog(uniqueId);
        var sourceName = ReadSourceName(sourceNameProp, safeId, warnings);
        var sourceDescription = ReadSourceDescription(sourceDescriptionProp, safeId, warnings);
        var sourceMeta = ReadSourceMeta(sourceMetaProp, configSourceMetaProp, configMetaProp, safeId, warnings);
        return new DbtSourceMetadata(sourceName, sourceDescription, sourceMeta);
    }

    private static string? ReadSourceName(JsonElement? propOpt, string safeId, RelationCollector warnings)
    {
        if (propOpt is not { } prop || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            warnings.Warn($"Source '{safeId}' declared an invalid source_name (SOURCE_NAME_INVALID_SHAPE); the value was skipped.");
            return null;
        }

        var raw = prop.GetString();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (!DbtIdentifierSanitizer.IsValidIdentifier(raw))
        {
            warnings.Warn($"Source '{safeId}' declared an invalid source_name (SOURCE_NAME_INVALID); the value was sanitized.");
            var sanitized = DbtIdentifierSanitizer.ForLog(raw).Trim();
            return string.IsNullOrWhiteSpace(sanitized) ? null : sanitized;
        }

        return raw.Length > MaxSourceNameLength ? raw[..MaxSourceNameLength] : raw;
    }

    private static string? ReadSourceDescription(JsonElement? propOpt, string safeId, RelationCollector warnings)
    {
        if (propOpt is not { } prop || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            warnings.Warn($"Source '{safeId}' declared an invalid source_description (SOURCE_DESCRIPTION_INVALID_SHAPE); the value was skipped.");
            return null;
        }

        var raw = prop.GetString();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (CountRunes(raw) > MaxSourceDescriptionRunes)
        {
            warnings.Warn($"Source '{safeId}' declared a source_description exceeding {MaxSourceDescriptionRunes} characters (SOURCE_DESCRIPTION_TRUNCATED); the text was truncated.");
        }

        return DiscoveryTextSanitizer.SanitizeSourceDescription(raw);
    }

    private static IReadOnlyDictionary<string, string>? ReadSourceMeta(
        JsonElement? sourceMetaProp,
        JsonElement? configSourceMetaProp,
        JsonElement? configMetaProp,
        string safeId,
        RelationCollector warnings)
    {
        if (!TrySelectSourceMetaElement(sourceMetaProp, configSourceMetaProp, configMetaProp, safeId, warnings, out var metaObj))
        {
            return null;
        }

        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var estimatedBytes = 2;
        var warnedKeyCap = false;
        var warnedKeyLen = false;
        var warnedValLen = false;
        var warnedSizeCap = false;

        foreach (var prop in metaObj.EnumerateObject())
        {
            if (prop.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            {
                continue;
            }

            if (dict.Count >= MaxRawSourceMetaKeys)
            {
                if (!warnedKeyCap)
                {
                    warnings.Warn($"Source '{safeId}' declared more than {MaxRawSourceMetaKeys} source_meta keys (SOURCE_META_TOO_MANY_KEYS); excess keys were skipped.");
                    warnedKeyCap = true;
                }
                break;
            }

            if (string.IsNullOrWhiteSpace(prop.Name))
            {
                continue;
            }

            if (CountRunes(prop.Name) > MaxRawSourceMetaKeyRunes)
            {
                if (!warnedKeyLen)
                {
                    warnings.Warn($"Source '{safeId}' declared a source_meta key exceeding {MaxRawSourceMetaKeyRunes} characters (SOURCE_META_KEY_TOO_LONG); the entry was skipped.");
                    warnedKeyLen = true;
                }
                continue;
            }

            var valText = JsonValueText.From(prop.Value);
            if (CountRunes(valText) > MaxRawSourceMetaValueRunes)
            {
                if (!warnedValLen)
                {
                    warnings.Warn($"Source '{safeId}' declared a source_meta value exceeding {MaxRawSourceMetaValueRunes} characters (SOURCE_META_VALUE_TRUNCATED); the value was truncated.");
                    warnedValLen = true;
                }

                valText = TruncateRunes(valText, MaxRawSourceMetaValueRunes);
            }

            var entryBytes = Encoding.UTF8.GetByteCount(prop.Name) + Encoding.UTF8.GetByteCount(valText) + 6;
            if (estimatedBytes + entryBytes > MaxRawSourceMetaBytes)
            {
                if (!warnedSizeCap)
                {
                    warnings.Warn($"Source '{safeId}' declared source_meta exceeding {MaxRawSourceMetaBytes} bytes (SOURCE_META_SIZE_EXCEEDED); remaining keys were skipped.");
                    warnedSizeCap = true;
                }
                break;
            }

            estimatedBytes += entryBytes;
            dict[prop.Name] = valText;
        }

        return dict.Count > 0 ? dict : null;
    }

    private static bool TrySelectSourceMetaElement(
        JsonElement? sourceMetaProp,
        JsonElement? configSourceMetaProp,
        JsonElement? configMetaProp,
        string safeId,
        RelationCollector warnings,
        out JsonElement metaObj)
    {
        if (sourceMetaProp is { } smProp && smProp.ValueKind != JsonValueKind.Null)
        {
            if (smProp.ValueKind != JsonValueKind.Object)
            {
                warnings.Warn($"Source '{safeId}' declared an invalid source_meta value (SOURCE_META_INVALID_SHAPE); the declaration was skipped.");
                metaObj = default;
                return false;
            }

            if (smProp.EnumerateObject().Any())
            {
                metaObj = smProp;
                return true;
            }
        }

        if (configSourceMetaProp is { } cfgSm && cfgSm.ValueKind != JsonValueKind.Null)
        {
            if (cfgSm.ValueKind != JsonValueKind.Object)
            {
                warnings.Warn($"Source '{safeId}' declared an invalid config.source_meta value (SOURCE_META_INVALID_SHAPE); the declaration was skipped.");
                metaObj = default;
                return false;
            }

            if (cfgSm.EnumerateObject().Any())
            {
                metaObj = cfgSm;
                return true;
            }
        }

        if (configMetaProp is { } cfgMeta && cfgMeta.ValueKind != JsonValueKind.Null)
        {
            if (cfgMeta.ValueKind != JsonValueKind.Object)
            {
                warnings.Warn($"Source '{safeId}' declared an invalid config.meta value (SOURCE_META_INVALID_SHAPE); the declaration was skipped.");
                metaObj = default;
                return false;
            }

            if (cfgMeta.EnumerateObject().Any())
            {
                metaObj = cfgMeta;
                return true;
            }
        }

        metaObj = default;
        return false;
    }

    private static int CountRunes(string text)
    {
        var count = 0;
        foreach (var _ in text.EnumerateRunes())
        {
            count++;
        }
        return count;
    }

    private static string TruncateRunes(string text, int maxRunes)
    {
        var sb = new StringBuilder(Math.Min(text.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            if (count >= maxRunes)
            {
                break;
            }

            sb.Append(rune);
            count++;
        }

        return sb.ToString();
    }
}
