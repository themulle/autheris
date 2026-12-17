namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Options;

/// <summary>
/// Language data of the catalog search tokenizer: synonym expansion, stop words and the optional German word forms (light stemming
/// and compound parts). <see cref="Default"/> is the behaviour without configuration; the index and its queries always use one
/// vocabulary, so index-time and query-time tokens agree.
/// </summary>
public sealed class CatalogSearchVocabulary
{
    /// <summary>Largest number of synonym entries accepted (bounds the tokenizer memory).</summary>
    public const int MaxSynonymEntries = 1000;

    /// <summary>Largest number of expansions per synonym entry.</summary>
    public const int MaxSynonymsPerEntry = 16;

    /// <summary>Largest number of stop words accepted.</summary>
    public const int MaxStopWords = 500;

    /// <summary>Longest synonym key, synonym or stop word in characters.</summary>
    public const int MaxWordLength = 64;

    private static readonly Dictionary<string, string[]> DefaultSynonymMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["cust"] = ["customer", "kunde"],
        ["kna1"] = ["customer", "kunde", "debitor", "stammdaten"],
        ["vbak"] = ["sales", "auftrag", "order", "verkaufsbeleg"],
        ["vbap"] = ["sales", "item", "position", "auftragsposition"],
        ["inv"] = ["invoice", "rechnung", "faktura"],
        ["rev"] = ["revenue", "umsatz", "erloes"],
        ["fct"] = ["fact", "fakten"],
        ["dim"] = ["dimension", "stammdaten"],
        ["tx"] = ["transaction", "transaktion", "buchung"],
        ["addr"] = ["address", "adresse", "anschrift"],
        ["usr"] = ["user", "benutzer", "anwender"],
        ["prod"] = ["product", "produkt", "artikel"],
        ["emp"] = ["employee", "mitarbeiter", "angestellter"],
        ["storn"] = ["storno", "cancellation", "widerruf"],
        ["sal"] = ["salary", "gehalt", "lohn"]
    };

    private static readonly string[] DefaultStopWordList =
    [
        "the", "a", "an", "and", "or", "for", "with", "in", "on", "at", "by", "of", "to",
        "der", "die", "das", "und", "oder", "fuer", "mit", "in", "von", "zu", "im", "am", "des", "den"
    ];

    /// <summary>Today's synonyms and stop words, German word forms off.</summary>
    public static CatalogSearchVocabulary Default { get; } = new(DefaultSynonymMap, DefaultStopWordList, germanWordForms: false);

    /// <summary>The default synonym map (abbreviation to expansions).</summary>
    public static IReadOnlyDictionary<string, string[]> DefaultSynonyms => DefaultSynonymMap;

    /// <summary>The default stop words.</summary>
    public static IReadOnlyList<string> DefaultStopWords => DefaultStopWordList;

    /// <summary>
    /// A vocabulary from configured values: <paramref name="synonyms"/> and <paramref name="stopWords"/> replace the defaults when
    /// given (null keeps the default). Entries are trimmed and lower-cased; empty and oversized entries are dropped and the sizes are
    /// capped, so configuration can never make the tokenizer unbounded.
    /// </summary>
    public CatalogSearchVocabulary(
        IReadOnlyDictionary<string, string[]>? synonyms = null,
        IEnumerable<string>? stopWords = null,
        bool germanWordForms = false)
    {
        Synonyms = NormalizeSynonyms(synonyms ?? DefaultSynonymMap);
        StopWords = NormalizeWords(stopWords ?? DefaultStopWordList, MaxStopWords).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        GermanWordForms = germanWordForms;
    }

    /// <summary>
    /// The vocabulary configured in <c>Gateway:CatalogSearch</c> (<see cref="CatalogSearchOptions.Synonyms"/>,
    /// <see cref="CatalogSearchOptions.StopWords"/>, <see cref="CatalogSearchOptions.GermanWordForms"/>);
    /// <see cref="Default"/> when nothing is configured.
    /// </summary>
    public static CatalogSearchVocabulary From(CatalogSearchOptions? options) =>
        options is null || (options.Synonyms is null && options.StopWords is null && !options.GermanWordForms)
            ? Default
            : new CatalogSearchVocabulary(options.Synonyms, options.StopWords, options.GermanWordForms);

    /// <summary>Abbreviation (lower case) to the words it expands to at index time.</summary>
    public FrozenDictionary<string, string[]> Synonyms { get; }

    /// <summary>Words dropped from indexed texts and queries.</summary>
    public FrozenSet<string> StopWords { get; }

    /// <summary>When true, light German stemming adds word stems and partial matches at known word parts count as compound parts.</summary>
    public bool GermanWordForms { get; }

    private static FrozenDictionary<string, string[]> NormalizeSynonyms(IReadOnlyDictionary<string, string[]> source)
    {
        var result = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var (rawKey, rawValues) in source)
        {
            if (result.Count >= MaxSynonymEntries)
            {
                break;
            }

            var key = NormalizeWord(rawKey);
            if (key is null || rawValues is null)
            {
                continue;
            }

            var values = NormalizeWords(rawValues, MaxSynonymsPerEntry).ToArray();
            if (values.Length > 0)
            {
                result[key] = values;
            }
        }

        return result.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> NormalizeWords(IEnumerable<string> source, int max) =>
        source.Select(NormalizeWord).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).Take(max);

    private static string? NormalizeWord(string? word)
    {
        var trimmed = word?.Trim();
        return string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxWordLength ? null : trimmed.ToLowerInvariant();
    }
}
