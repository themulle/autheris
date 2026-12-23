namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Threading;

// Glossary labels bound to columns. Which columns a caller sees is decided after the ranking, so these labels must not influence any number another
// table is scored with: they are left out of document frequencies, field lengths and the expansion vocabulary, and score their own table only.
public sealed partial class Bm25SearchIndex
{
    private (int Id, string Token)[]? _columnTermWords;

    /// <summary>
    /// The column labels that match a query. A word that no scored field holds counts as if one document held it; which tables a label is bound to is
    /// never part of a number.
    /// </summary>
    private sealed class ColumnTermPlan(double newWordIdf, Dictionary<int, (string Token, double Idf, double Factor)>?[] partials, bool[] matching)
    {
        public double NewWordIdf { get; } = newWordIdf;

        /// <summary>True when a column label of the document holds a word that matches the query. Most documents hold none.</summary>
        public bool Touches(IndexedDocument doc)
        {
            for (int at = doc.FieldStarts[StatisticFields]; at < doc.FieldStarts[StatisticFields + 1]; at++)
            {
                if (doc.TermIds[at] < matching.Length && matching[doc.TermIds[at]]) return true;
            }

            return false;
        }

        /// <summary>Raises <paramref name="best"/> to the best partial match of query term <paramref name="q"/> in the column labels of the document.</summary>
        public void BestPartial(IndexedDocument doc, int q, double weight, ref double best, ref string? bestToken)
        {
            if (partials[q] is not { } candidates) return;

            for (int at = doc.FieldStarts[StatisticFields]; at < doc.FieldStarts[StatisticFields + 1]; at++)
            {
                if (!candidates.TryGetValue(doc.TermIds[at], out var candidate)) continue;

                double partial = candidate.Factor * Saturate(candidate.Idf, weight * doc.TermFrequencies[at]);
                if (partial > best)
                {
                    best = partial;
                    bestToken = candidate.Token;
                }
            }
        }
    }

    /// <summary>The plan for the column labels, or null when no label matches the query.</summary>
    private ColumnTermPlan? PlanColumnTerms(QueryTermPlan[] plan, CorpusStats stats)
    {
        var words = GetColumnTermWords();
        if (words.Length == 0) return null;

        double newWordIdf = Math.Log(1.0 + (stats.DocCount - 0.5) / 1.5);
        var partials = new Dictionary<int, (string Token, double Idf, double Factor)>?[plan.Length];
        bool[]? matching = null;
        for (int q = 0; q < plan.Length; q++)
        {
            var term = plan[q].Term;
            foreach (var (id, token) in words)
            {
                if (id == plan[q].TermId)
                {
                    (matching ??= new bool[words[^1].Id + 1])[id] = true;
                }
                else if (term.Length >= MinPartialMatchLength && token.Length > term.Length && token.Contains(term, StringComparison.Ordinal))
                {
                    (matching ??= new bool[words[^1].Id + 1])[id] = true;
                    var factor = _vocabularyRules.GermanWordForms && IsCompoundPart(token, term, stats) ? CompoundPartMatchFactor : PartialMatchFactor;
                    (partials[q] ??= [])[id] = (token, ComputeIdf(stats, token) ?? newWordIdf, factor);
                }
            }
        }

        return matching is null ? null : new ColumnTermPlan(newWordIdf, partials, matching);
    }

    // The order of the hits without their column terms: highest score first, then document order, like the hits themselves.
    private static (double Score, int Ordinal)[] BaseOrder(List<ScoredDocument> hits)
    {
        var order = new (double Score, int Ordinal)[hits.Count];
        for (int i = 0; i < order.Length; i++) order[i] = (hits[i].BaseScore, hits[i].Ordinal);
        Array.Sort(order, static (a, b) => CompareRank(a, b));
        return order;
    }

    private static int CompareRank((double Score, int Ordinal) a, (double Score, int Ordinal) b)
    {
        int byScore = b.Score.CompareTo(a.Score);
        return byScore != 0 ? byScore : a.Ordinal.CompareTo(b.Ordinal);
    }

    /// <summary>The number of tables that come before <paramref name="hit"/> when only their scores without column terms count.</summary>
    private static int RankOf((double Score, int Ordinal)[] baseOrder, ScoredDocument hit)
    {
        int at = Array.BinarySearch(baseOrder, (hit.Score, hit.Ordinal), Comparer<(double Score, int Ordinal)>.Create(CompareRank));
        return at >= 0 ? at : ~at;
    }

    // Every word of a column label of the index, by ascending id. A word of a table the caller cannot see matches no document of the caller and changes nothing.
    private (int Id, string Token)[] GetColumnTermWords()
    {
        if (Volatile.Read(ref _columnTermWords) is { } known) return known;

        var ids = new HashSet<int>();
        void Collect(IndexedDocument doc)
        {
            for (int at = doc.FieldStarts[StatisticFields]; at < doc.FieldStarts[StatisticFields + 1]; at++) ids.Add(doc.TermIds[at]);
        }

        for (int i = 0; i < _baseDocuments.Count; i++)
        {
            if (!_baseTombstones.Contains(i)) Collect(_baseDocuments[i]);
        }

        foreach (var doc in _deltaDocuments.Values) Collect(doc);

        var built = new (int, string)[ids.Count];
        var n = 0;
        foreach (var id in ids) built[n++] = (id, _terms.TermOf(id));
        Array.Sort(built, static (a, b) => a.Item1.CompareTo(b.Item1));
        Volatile.Write(ref _columnTermWords, built);
        return built;
    }
}
