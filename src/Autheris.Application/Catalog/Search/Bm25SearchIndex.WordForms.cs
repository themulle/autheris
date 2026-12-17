namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;

// Issue #1901: compound parts of the optional German word forms. Whether the rest of a compound consists of known words is decided on
// the caller's corpus statistics only, so words of documents or fields the caller cannot see never raise a score.
public sealed partial class Bm25SearchIndex
{
    /// <summary>
    /// True when <paramref name="term"/> is a part of the compound <paramref name="candidate"/>: at one occurrence, every non-empty side
    /// (with or without a linking element) is itself a word of the visible corpus. The corpus check uses the caller's statistics only,
    /// so a word that occurs only in documents or fields the caller cannot see never makes a compound part.
    /// </summary>
    private static bool IsCompoundPart(string candidate, string term, CorpusStats stats)
    {
        foreach (var (prefix, suffix) in GermanWordForms.SidesAround(candidate, term))
        {
            if (IsKnownSide(prefix, isPrefix: true, stats) && IsKnownSide(suffix, isPrefix: false, stats))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsKnownSide(string side, bool isPrefix, CorpusStats stats)
    {
        if (GermanWordForms.IsEmptyOrLink(side))
        {
            return true;
        }

        foreach (var word in GermanWordForms.SideWords(side, isPrefix))
        {
            if (stats.DocumentFrequency(word) > 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Adds the indexed words next to a query term inside the relevant compounds, so their document frequency is counted over the
    /// visible documents and fields like every other statistic (compound parts are decided on the caller's view only).
    /// </summary>
    private void AddCompoundSideWords(List<string> relevantTokens, string[] queryTerms)
    {
        var known = new HashSet<string>(relevantTokens, StringComparer.OrdinalIgnoreCase);
        int compoundCount = relevantTokens.Count;
        for (int r = 0; r < compoundCount; r++)
        {
            var token = relevantTokens[r];
            foreach (var term in queryTerms)
            {
                if (term.Length < MinPartialMatchLength || token.Length <= term.Length) continue;

                foreach (var (prefix, suffix) in GermanWordForms.SidesAround(token, term))
                {
                    AddIndexedSideWords(prefix, isPrefix: true);
                    AddIndexedSideWords(suffix, isPrefix: false);
                }
            }
        }

        void AddIndexedSideWords(string side, bool isPrefix)
        {
            foreach (var word in GermanWordForms.SideWords(side, isPrefix))
            {
                if (_terms.Find(word) != NoTerm && known.Add(word))
                {
                    relevantTokens.Add(word);
                }
            }
        }
    }
}
