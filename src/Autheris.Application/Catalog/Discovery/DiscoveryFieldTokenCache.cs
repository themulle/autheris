namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Concurrent;
using System.Threading;
using Autheris.Application.Catalog.Search;

/// <summary>
/// The search tokens of one catalog text field (a table or column name, data type, description or localized text), keyed by the
/// field text itself. Tokens depend only on the text, never on the caller, so one entry serves every caller; which fields count for
/// a caller is decided by the field enumeration of <see cref="DiscoveryVisibleTextMatcher"/> on every request. A changed text is a
/// different key, so an entry can never be stale; catalog churn only leaves unused entries behind, which the bounded two-generation
/// rotation drops (an entry not read during one full generation is released).
/// </summary>
internal static class DiscoveryFieldTokenCache
{
    /// <summary>Separates the tokens of a field in the cached form. A NUL inside catalog text (which the sanitizers already reject for
    /// descriptions) would split a token in two; both parts still come from the same field, so what counts for a caller is unchanged.</summary>
    internal const char TokenSeparator = '\0';

    // Entries per generation. Two generations bound the cache to twice this number of fields; a 5,000-table catalog with 40 columns
    // per table has about 400,000 distinct fields, so the working set of such a catalog fits one generation.
    internal const int MaxEntriesPerGeneration = 1 << 20;

    // A pure memo of a function of the text (like the sanitizer's source description cache): nothing host-, tenant- or caller-specific
    // is held, so one process-wide instance is safe to share between hosts.
    private static readonly Generations Cache = new();

    /// <summary>The distinct lower-case tokens of <paramref name="field"/> (with abbreviation expansion), joined by <see cref="TokenSeparator"/>.</summary>
    public static string TokensOf(string field) => Cache.TokensOf(field);

    /// <summary>True when a token of the cached form matches <paramref name="term"/>: the token contains the term, or a token of at least
    /// <paramref name="minContainedTokenLength"/> characters is contained in the term (the rule of the index-based search).</summary>
    public static bool AnyTokenMatches(string tokens, string term, int minContainedTokenLength)
    {
        var rest = tokens.AsSpan();
        var termSpan = term.AsSpan();
        while (true)
        {
            var end = rest.IndexOf(TokenSeparator);
            var token = end < 0 ? rest : rest[..end];
            if (token.Length > 0 &&
                (token.Contains(termSpan, StringComparison.Ordinal) ||
                 (token.Length >= minContainedTokenLength && termSpan.Contains(token, StringComparison.Ordinal))))
            {
                return true;
            }

            if (end < 0)
            {
                return false;
            }

            rest = rest[(end + 1)..];
        }
    }

    /// <summary>Entries in the current generation (tests and diagnostics).</summary>
    internal static int CurrentGenerationCount => Cache.CurrentCount;

    private static string Join(string[] tokens) =>
        tokens.Length switch
        {
            0 => string.Empty,
            1 => tokens[0],
            _ => string.Join(TokenSeparator, tokens)
        };

    private sealed class Generations
    {
        private readonly object _rotationGate = new();
        private ConcurrentDictionary<string, string> _current = NewGeneration();
        private ConcurrentDictionary<string, string> _previous = NewGeneration();
        private int _currentCount;

        public int CurrentCount => Volatile.Read(ref _currentCount);

        public string TokensOf(string field)
        {
            var current = Volatile.Read(ref _current);
            if (current.TryGetValue(field, out var tokens))
            {
                return tokens;
            }

            // An entry still in use moves from the previous generation to the current one on its next read.
            if (!Volatile.Read(ref _previous).TryGetValue(field, out tokens))
            {
                tokens = Join(SmartSchemaTokenizer.Tokenize(field, expandAbbreviations: true));
            }

            if (current.TryAdd(field, tokens) && Interlocked.Increment(ref _currentCount) >= MaxEntriesPerGeneration)
            {
                Rotate(current);
            }

            return tokens;
        }

        private void Rotate(ConcurrentDictionary<string, string> full)
        {
            lock (_rotationGate)
            {
                if (!ReferenceEquals(_current, full))
                {
                    return;
                }

                Volatile.Write(ref _previous, full);
                Volatile.Write(ref _current, NewGeneration());
                Volatile.Write(ref _currentCount, 0);
            }
        }

        private static ConcurrentDictionary<string, string> NewGeneration() => new(StringComparer.Ordinal);
    }
}
