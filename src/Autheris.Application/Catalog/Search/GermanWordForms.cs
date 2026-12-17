namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;

/// <summary>
/// Light German word forms for the catalog search (off unless <see cref="CatalogSearchVocabulary.GermanWordForms"/> is set): a
/// dictionary-free suffix stemmer in the style of CISTEM and the word parts around a query term inside a compound. Both work on
/// lower-case, umlaut-folded tokens as the tokenizer produces them.
/// </summary>
public static class GermanWordForms
{
    /// <summary>A stem is never shorter than this.</summary>
    public const int MinStemLength = 3;

    /// <summary>A word part of a compound is never shorter than this.</summary>
    public const int MinCompoundPartLength = 3;

    // Linking elements (Fugenelemente) between the parts of a German compound, longest first.
    private static readonly string[] LinkingElements = ["es", "en", "s", "n", "e"];

    /// <summary>
    /// The stem of <paramref name="token"/>: strips <c>em</c>, <c>er</c> and <c>nd</c> (from words longer than five letters), then
    /// repeatedly <c>e</c>, <c>s</c> and <c>n</c>, keeping at least <see cref="MinStemLength"/> letters. Tokens with other characters
    /// than ASCII letters are returned unchanged, so identifiers such as <c>kna1</c> are never stemmed.
    /// </summary>
    public static string Stem(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (token.Length <= MinStemLength || !IsAsciiLetters(token))
        {
            return token;
        }

        var length = token.Length;
        while (length > MinStemLength)
        {
            if (length > 5 && (EndsWith(token, length, "em") || EndsWith(token, length, "er") || EndsWith(token, length, "nd")))
            {
                length -= 2;
            }
            else if (token[length - 1] is 'e' or 's' or 'n')
            {
                length--;
            }
            else
            {
                break;
            }
        }

        return length == token.Length ? token : token[..length];
    }

    /// <summary>
    /// The text before and after each occurrence of <paramref name="term"/> inside <paramref name="compound"/> (never both empty, since
    /// the compound is longer than the term).
    /// </summary>
    public static IEnumerable<(string Prefix, string Suffix)> SidesAround(string compound, string term)
    {
        ArgumentNullException.ThrowIfNull(compound);
        ArgumentNullException.ThrowIfNull(term);
        if (term.Length == 0 || compound.Length <= term.Length)
        {
            yield break;
        }

        var at = compound.IndexOf(term, StringComparison.Ordinal);
        while (at >= 0)
        {
            yield return (compound[..at], compound[(at + term.Length)..]);
            at = compound.IndexOf(term, at + 1, StringComparison.Ordinal);
        }
    }

    /// <summary>True when <paramref name="side"/> is empty or a bare linking element: nothing on that side needs to be a word.</summary>
    public static bool IsEmptyOrLink(string side)
    {
        ArgumentNullException.ThrowIfNull(side);
        return side.Length == 0 || Array.IndexOf(LinkingElements, side) >= 0;
    }

    /// <summary>
    /// The words a side of a compound part may be: the side itself and the side without a linking element next to the term (at its
    /// end for a prefix, at its start for a suffix); only forms of at least <see cref="MinCompoundPartLength"/> letters.
    /// </summary>
    public static IEnumerable<string> SideWords(string side, bool isPrefix)
    {
        ArgumentNullException.ThrowIfNull(side);
        if (side.Length >= MinCompoundPartLength)
        {
            yield return side;
        }

        foreach (var link in LinkingElements)
        {
            if (side.Length - link.Length >= MinCompoundPartLength &&
                (isPrefix ? side.EndsWith(link, StringComparison.Ordinal) : side.StartsWith(link, StringComparison.Ordinal)))
            {
                yield return isPrefix ? side[..^link.Length] : side[link.Length..];
            }
        }
    }

    private static bool EndsWith(string token, int length, string suffix) =>
        token.AsSpan(0, length).EndsWith(suffix, StringComparison.Ordinal);

    private static bool IsAsciiLetters(string token)
    {
        foreach (var c in token)
        {
            if (c is < 'a' or > 'z')
            {
                return false;
            }
        }

        return true;
    }
}
