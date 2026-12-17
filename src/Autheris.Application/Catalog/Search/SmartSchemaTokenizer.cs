namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

/// <summary>
/// Smart tokenizer for data catalog and database schema metadata.
/// Handles casing conventions (snake_case, camelCase, PascalCase) as well as
/// domain-specific abbreviations and bilingual stop words (<see cref="CatalogSearchVocabulary"/>).
/// </summary>
public static class SmartSchemaTokenizer
{
    private static readonly Regex CasingSplitRegex = new(@"[_\-\.\s/]+|(?<!^)(?=[A-Z][a-z])|(?<=[a-z])(?=[A-Z])", RegexOptions.Compiled);

    /// <summary>
    /// The search tokens of <paramref name="text"/> under <paramref name="vocabulary"/> (<see cref="CatalogSearchVocabulary.Default"/>
    /// when null): split at separators and casing, lower-cased, stop words removed, umlaut and accent folded variants added, synonyms
    /// added when <paramref name="expandAbbreviations"/> is set and, with German word forms on, the stem of each word added.
    /// </summary>
    public static string[] Tokenize(string? text, bool expandAbbreviations = true, CatalogSearchVocabulary? vocabulary = null)
    {
        if (string.IsNullOrWhiteSpace(text)) return [];

        var words = vocabulary ?? CatalogSearchVocabulary.Default;
        var stopWords = words.StopWords;
        var rawTokens = CasingSplitRegex.Split(text)
            .Where(t => t.Length >= 2)
            .Select(t => t.ToLowerInvariant())
            .Where(t => !stopWords.Contains(t))
            .ToList();

        var diacriticExpanded = new List<string>(rawTokens.Count * 3);
        foreach (var t in rawTokens)
        {
            diacriticExpanded.Add(t);
            var folded = DiacriticNormalizer.FoldGermanUmlauts(t).ToLowerInvariant();
            if (!string.Equals(folded, t, StringComparison.OrdinalIgnoreCase))
            {
                diacriticExpanded.Add(folded);
            }

            var stripped = DiacriticNormalizer.StripAccents(t).ToLowerInvariant();
            if (!string.Equals(stripped, t, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(stripped, folded, StringComparison.OrdinalIgnoreCase))
            {
                diacriticExpanded.Add(stripped);
            }
        }

        if (words.GermanWordForms)
        {
            var count = diacriticExpanded.Count;
            for (var i = 0; i < count; i++)
            {
                var stem = GermanWordForms.Stem(diacriticExpanded[i]);
                if (!ReferenceEquals(stem, diacriticExpanded[i]))
                {
                    diacriticExpanded.Add(stem);
                }
            }
        }

        if (!expandAbbreviations) return diacriticExpanded.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        var synonymMap = words.Synonyms;
        var expanded = new List<string>(diacriticExpanded.Count * 2);
        foreach (var token in diacriticExpanded)
        {
            expanded.Add(token);
            if (synonymMap.TryGetValue(token, out var synonyms))
            {
                expanded.AddRange(synonyms);
            }
        }

        return expanded.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
}
