namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Docs.Services;

/// <summary>
/// Sanitises untrusted, externally provided catalog metadata using the shared rune filtering rules,
/// Unicode NFC normalisation, and rune-boundary length capping.
/// </summary>
public static class DiscoveryTextSanitizer
{
    public const int MaxDisplayNameRunes = 200;
    public const int MaxDescriptionRunes = 2000;
    public const int MaxSourceDescriptionRunes = MaxDescriptionRunes * 4;
    public const int MaxSourceMetaKeys = 32;
    public const int MaxSourceMetaKeyRunes = 64;
    public const int MaxSourceMetaValueRunes = 512;
    public const int MaxSourceMetaJsonBytes = 4096;
    public const int MaxTagRunes = 64;
    public const int MaxTagCount = 20;
    public const int MaxMcpPayloadBytes = 64 * 1024;
    private const int SourceDescriptionCacheMaxEntries = 64;

    private static readonly ConcurrentDictionary<string, string> SourceDescriptionCache = new(StringComparer.Ordinal);

    private static readonly HashSet<string> ReservedSourceMetaKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "rls_filter",
        "owner_email",
        "autheris",
        "pii",
        "is_pii",
        "sensitivity",
        "classification_review",
        "indexes",
        "synthetic_samples",
        "golden_queries",
        "long_description",
        "origin",
        "history",
        "requiredFilterColumns",
        "requiredFilterColumnGroups"
    };

    public static bool IsReservedSourceMetaKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return true;
        }

        var trimmed = key.Trim();
        return ReservedSourceMetaKeys.Contains(trimmed)
            || trimmed.StartsWith("autheris.", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("required_filter_", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("release_", StringComparison.OrdinalIgnoreCase);
    }

    public static string? SanitizeSourceDescription(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return null;
        }

        if (SourceDescriptionCache.TryGetValue(input, out var cached))
        {
            return cached.Length == 0 ? null : cached;
        }

        var clean = SanitizeText(input, MaxSourceDescriptionRunes, allowNewlinesAndTabs: true) ?? string.Empty;
        if (SourceDescriptionCache.Count >= SourceDescriptionCacheMaxEntries)
        {
            SourceDescriptionCache.Clear();
        }

        SourceDescriptionCache.TryAdd(input, clean);
        return clean.Length == 0 ? null : clean;
    }

    public static IReadOnlyDictionary<string, string>? SanitizeSourceMeta(IReadOnlyDictionary<string, string>? sourceMeta)
    {
        if (sourceMeta is null || sourceMeta.Count == 0)
        {
            return null;
        }

        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var upperBoundJsonBytes = 2; // "{}"
        foreach (var (rawKey, rawValue) in sourceMeta
            .OrderBy(static kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static kv => kv.Key, StringComparer.Ordinal))
        {
            if (result.Count >= MaxSourceMetaKeys)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(rawKey))
            {
                continue;
            }

            if (IsReservedSourceMetaKey(rawKey))
            {
                continue;
            }

            var cleanKey = SanitizeText(rawKey, MaxSourceMetaKeyRunes, allowNewlinesAndTabs: false);
            if (string.IsNullOrEmpty(cleanKey) || IsReservedSourceMetaKey(cleanKey) || result.ContainsKey(cleanKey))
            {
                continue;
            }

            var cleanValue = SanitizeText(rawValue, MaxSourceMetaValueRunes, allowNewlinesAndTabs: true);
            if (string.IsNullOrEmpty(cleanValue))
            {
                continue;
            }

            result[cleanKey] = cleanValue;
            // Worst-case JSON expansion is 6 bytes per UTF-16 code unit (\uXXXX) plus quotes, colon, comma.
            upperBoundJsonBytes += 6 * (cleanKey.Length + cleanValue.Length) + 6;
            if (upperBoundJsonBytes > MaxSourceMetaJsonBytes &&
                JsonSerializer.SerializeToUtf8Bytes(result).Length > MaxSourceMetaJsonBytes)
            {
                result.Remove(cleanKey);
                break;
            }
        }

        return result.Count > 0 ? result : null;
    }

    public static IEnumerable<string> EnumerateSearchableSourceText(
        string? sourceDescription,
        IReadOnlyDictionary<string, string>? sourceMeta)
    {
        var cleanDesc = SanitizeSourceDescription(sourceDescription);
        if (!string.IsNullOrWhiteSpace(cleanDesc))
        {
            yield return cleanDesc;
        }

        var cleanMeta = SanitizeSourceMeta(sourceMeta);
        if (cleanMeta is null)
        {
            yield break;
        }

        foreach (var value in cleanMeta.Values)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                yield return value;
            }
        }
    }

    public static bool MatchesSourceText(
        string? sourceDescription,
        IReadOnlyDictionary<string, string>? sourceMeta,
        string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return false;
        }

        foreach (var text in EnumerateSearchableSourceText(sourceDescription, sourceMeta))
        {
            if (text.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string? SanitizeText(string? input, int maxRunes = MaxDescriptionRunes, bool allowNewlinesAndTabs = false)
    {
        if (input is null)
        {
            return null;
        }

        var normalized = input.IsNormalized(NormalizationForm.FormC) ? input : input.Normalize(NormalizationForm.FormC);
        var filtered = UntrustedTextRunes.FilterRunes(normalized, allowNewlinesAndTabs).Trim();
        return TruncateOnRuneBoundary(filtered, maxRunes);
    }

    /// <summary>Marker appended to a summary that was cut.</summary>
    public const string SummaryCutMarker = "…";

    /// <summary>Default maximum length (in runes) of the description summary in list and search results.</summary>
    public const int MaxSummaryRunes = 240;

    /// <summary>
    /// Sanitises <paramref name="input"/> like <see cref="SanitizeText"/>, then shortens it for list and search results:
    /// the first sentence when it fits in <paramref name="maxRunes"/>, otherwise a cut at the last word boundary (or on a rune boundary
    /// when there is none in the second half) followed by <see cref="SummaryCutMarker"/>. A sentence ends at <c>.</c>, <c>!</c> or <c>?</c>
    /// followed by white space and an upper-case letter; after a period the word before it must be longer than two characters, so
    /// abbreviations such as "z. B." or "Nr. 184" do not end it (#799). Text that already fits is returned unchanged.
    /// </summary>
    public static string? Summarize(string? input, int maxRunes = MaxSummaryRunes)
    {
        var clean = SanitizeText(input, MaxDescriptionRunes);
        if (string.IsNullOrEmpty(clean))
        {
            return clean;
        }

        var sentenceEnd = -1;
        for (var i = 0; i < clean.Length - 1; i++)
        {
            if (IsSentenceEnd(clean, i))
            {
                sentenceEnd = i + 1;
                break;
            }
        }

        var candidate = sentenceEnd > 0 ? clean[..sentenceEnd] : clean;
        var runeCount = 0;
        foreach (var _ in candidate.EnumerateRunes())
        {
            runeCount++;
        }

        if (runeCount <= maxRunes)
        {
            return candidate;
        }

        var cut = TruncateOnRuneBoundary(candidate, Math.Max(1, maxRunes - 1));
        var lastSpace = cut.AsSpan().LastIndexOf(' ');
        if (lastSpace >= cut.Length / 2)
        {
            cut = cut[..lastSpace];
        }

        return cut.TrimEnd() + SummaryCutMarker;
    }

    private static bool IsSentenceEnd(string text, int i)
    {
        var c = text[i];
        if (c is not ('.' or '!' or '?') || !char.IsWhiteSpace(text[i + 1]))
        {
            return false;
        }

        var next = i + 1;
        while (next < text.Length && char.IsWhiteSpace(text[next]))
        {
            next++;
        }

        if (next >= text.Length || !char.IsUpper(text[next]))
        {
            return false;
        }

        if (c != '.')
        {
            return true;
        }

        var wordLength = 0;
        for (var j = i - 1; j >= 0 && char.IsLetterOrDigit(text[j]); j--)
        {
            wordLength++;
        }

        return wordLength > 2;
    }

    public static string SanitizeRequiredText(string? input, string fallback, int maxRunes = MaxDisplayNameRunes)
    {
        var clean = SanitizeText(input, maxRunes, allowNewlinesAndTabs: false);
        return string.IsNullOrEmpty(clean) ? fallback : clean;
    }

    public static IReadOnlyList<string> SanitizeTags(IEnumerable<string>? tags)
    {
        if (tags is null)
        {
            return [];
        }

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in tags)
        {
            if (result.Count >= MaxTagCount)
            {
                break;
            }

            var clean = SanitizeText(raw, MaxTagRunes, allowNewlinesAndTabs: false);
            if (!string.IsNullOrEmpty(clean) && seen.Add(clean))
            {
                result.Add(clean);
            }
        }

        return result;
    }

    public static string TruncateUtf8ToMaxBytes(string json, int maxBytes = MaxMcpPayloadBytes)
    {
        ArgumentNullException.ThrowIfNull(json);
        if (Encoding.UTF8.GetByteCount(json) <= maxBytes)
        {
            return json;
        }

        var sb = new StringBuilder(json.Length);
        var bytes = 0;
        foreach (var rune in json.EnumerateRunes())
        {
            var runeBytes = rune.Utf8SequenceLength;
            if (bytes + runeBytes > maxBytes)
            {
                break;
            }

            sb.Append(rune);
            bytes += runeBytes;
        }

        return sb.ToString();
    }

    internal static string TruncateOnRuneBoundary(string text, int maxRunes)
    {
        if (maxRunes <= 0 || text.Length == 0)
        {
            return string.Empty;
        }

        // Without surrogates every char is one rune, so text that fits is returned as is (no copy).
        if (text.Length <= maxRunes && text.AsSpan().IndexOfAnyInRange('\uD800', '\uDFFF') < 0)
        {
            return text;
        }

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
