namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Text.Json;

/// <summary>
/// Reads optional <c>previous_unique_ids</c> declarations under <c>config.meta.autheris.previous_unique_ids</c> or
/// <c>meta.autheris.previous_unique_ids</c> (with flat <c>autheris.previous_unique_ids</c> fallback; <c>config.meta</c> wins over <c>meta</c>).
/// Fails closed on malformed shapes, oversized arrays, or invalid identifiers by emitting a sanitized warning and returning empty.
/// </summary>
internal static class DbtPreviousUniqueIdsReader
{
    internal const int MaxPreviousUniqueIds = 64;

    public static IReadOnlyList<string> Read(
        JsonElement? configMeta,
        JsonElement? nodeMeta,
        string uniqueId,
        RelationCollector warnings)
    {
        if (!TryGetDeclaration(configMeta, nodeMeta, out var declaration))
        {
            return Array.Empty<string>();
        }

        var safeId = DbtIdentifierSanitizer.ForLog(uniqueId);
        if (declaration.ValueKind == JsonValueKind.Null)
        {
            return Array.Empty<string>();
        }

        if (declaration.ValueKind != JsonValueKind.Array)
        {
            warnings.Warn($"Node '{safeId}' declared an invalid autheris.previous_unique_ids value (PREVIOUS_UNIQUE_IDS_INVALID_SHAPE); the declaration was ignored.");
            return Array.Empty<string>();
        }

        var count = declaration.GetArrayLength();
        if (count == 0)
        {
            return Array.Empty<string>();
        }

        if (count > MaxPreviousUniqueIds)
        {
            warnings.Warn($"Node '{safeId}' declared more than {MaxPreviousUniqueIds} autheris.previous_unique_ids entries (PREVIOUS_UNIQUE_IDS_TOO_MANY); the declaration was ignored.");
            return Array.Empty<string>();
        }

        var result = new List<string>(count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in declaration.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                warnings.Warn($"Node '{safeId}' declared a non-string entry in autheris.previous_unique_ids (PREVIOUS_UNIQUE_IDS_INVALID_ENTRY); the declaration was ignored.");
                return Array.Empty<string>();
            }

            var value = item.GetString();
            if (!DbtIdentifierSanitizer.IsValidIdentifier(value))
            {
                warnings.Warn($"Node '{safeId}' declared an invalid entry in autheris.previous_unique_ids (PREVIOUS_UNIQUE_IDS_INVALID_ENTRY); the declaration was ignored.");
                return Array.Empty<string>();
            }

            if (string.Equals(value, uniqueId, StringComparison.Ordinal))
            {
                continue;
            }

            if (seen.Add(value!))
            {
                result.Add(value!);
            }
        }

        return result.Count == 0 ? Array.Empty<string>() : result;
    }

    private static bool TryGetDeclaration(JsonElement? configMeta, JsonElement? nodeMeta, out JsonElement declaration)
    {
        if (TryGetFromMetaObject(configMeta, out declaration))
        {
            return true;
        }

        if (TryGetFromMetaObject(nodeMeta, out declaration))
        {
            return true;
        }

        declaration = default;
        return false;
    }

    private static bool TryGetFromMetaObject(JsonElement? metaElem, out JsonElement declaration)
    {
        if (metaElem is not { ValueKind: JsonValueKind.Object } meta)
        {
            declaration = default;
            return false;
        }

        if (meta.TryGetProperty("autheris", out var autherisElem) &&
            autherisElem.ValueKind == JsonValueKind.Object &&
            (autherisElem.TryGetProperty("previous_unique_ids", out declaration) ||
             autherisElem.TryGetProperty("previousUniqueIds", out declaration)))
        {
            return true;
        }

        if (meta.TryGetProperty("autheris.previous_unique_ids", out declaration) ||
            meta.TryGetProperty("autheris.previousUniqueIds", out declaration))
        {
            return true;
        }

        declaration = default;
        return false;
    }
}
