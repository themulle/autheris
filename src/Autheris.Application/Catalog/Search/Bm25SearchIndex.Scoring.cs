namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;

// The score of one document for a planned query.
public sealed partial class Bm25SearchIndex
{
    private static double PseudoTf(
        IndexedDocument doc,
        int termId,
        double[] avgFieldLength,
        double[] weights,
        int fieldLimit)
    {
        if (termId == NoTerm) return 0.0;

        double pseudoTf = 0.0;
        for (int f = 0; f < fieldLimit; f++)
        {
            if (avgFieldLength[f] <= 0.0) continue;
            int tf = doc.TermFrequency(f, termId);
            if (tf == 0) continue;

            // Declared search terms are a keyword list, not prose, and few tables have any: the corpus average of that sparse field
            // is tiny, so length normalization would crush every match in it. It is scored without length normalization.
            double norm = f == SearchTermsField ? 1.0 : 1.0 - B + B * (doc.FieldLengths[f] / avgFieldLength[f]);
            pseudoTf += weights[f] * tf / norm;
        }

        return double.IsFinite(pseudoTf) ? pseudoTf : 0.0;
    }

    private static double Saturate(double idf, double pseudoTf) => idf * (pseudoTf * (K1 + 1.0) / (pseudoTf + K1));

    /// <param name="BaseScore">The score without the column terms of the table.</param>
    private readonly record struct ScoredDocument(TableIdentifier TableId, double Score, IReadOnlyList<string> MatchedTerms, int Ordinal, double BaseScore);

    private static void ScoreDocument(
        IndexedDocument doc,
        int ordinal,
        QueryTermPlan[] fullPlan,
        QueryTermPlan[] tableLevelPlan,
        ColumnTermPlan? columnTerms,
        double[] avgFieldLength,
        double[] weights,
        Func<TableIdentifier, bool>? isColumnRestricted,
        string[] matchedScratch,
        List<ScoredDocument> hits)
    {
        bool restricted = isColumnRestricted != null && isColumnRestricted(doc.TableId);
        int fieldLimit = restricted ? FirstColumnField : StatisticFields;
        if (restricted || columnTerms?.Touches(doc) != true) columnTerms = null;
        var plan = restricted ? tableLevelPlan : fullPlan;

        double baseScore = columnTerms is null ? 0.0 : Score(doc, plan, null, avgFieldLength, weights, fieldLimit, matchedScratch).Score;
        var (score, matchedCount) = Score(doc, plan, columnTerms, avgFieldLength, weights, fieldLimit, matchedScratch);
        if (double.IsFinite(score) && score > 0.001)
        {
            hits.Add(new ScoredDocument(doc.TableId, score, matchedScratch.AsSpan(0, matchedCount).ToArray(), ordinal, columnTerms is null ? score : baseScore));
        }
    }

    private static (double Score, int MatchedCount) Score(
        IndexedDocument doc,
        QueryTermPlan[] plan,
        ColumnTermPlan? columnTerms,
        double[] avgFieldLength,
        double[] weights,
        int fieldLimit,
        string[] matchedScratch)
    {
        double score = 0.0;
        int matchedCount = 0;

        for (int q = 0; q < plan.Length; q++)
        {
            var entry = plan[q];

            // BM25F: weighted, per-field length-normalized pseudo term frequency
            double pseudoTf = entry.Idf is not null
                ? PseudoTf(doc, entry.TermId, avgFieldLength, weights, fieldLimit)
                : 0.0;
            if (columnTerms is not null) pseudoTf += weights[StatisticFields] * doc.TermFrequency(StatisticFields, entry.TermId);
            if (pseudoTf > 0.0)
            {
                score += Saturate(entry.Idf ?? columnTerms!.NewWordIdf, pseudoTf);
                matchedScratch[matchedCount++] = entry.Term;
                continue;
            }

            // No whole-word match in this document: the best partial match counts, at a lower weight.
            double bestPartial = 0.0;
            string? bestToken = null;
            foreach (var (token, termId, expansionIdf, factor) in entry.Expansions)
            {
                double partialTf = PseudoTf(doc, termId, avgFieldLength, weights, fieldLimit);
                if (partialTf <= 0.0) continue;

                double partial = factor * Saturate(expansionIdf, partialTf);
                if (partial > bestPartial)
                {
                    bestPartial = partial;
                    bestToken = token;
                }
            }

            columnTerms?.BestPartial(doc, q, weights[StatisticFields], ref bestPartial, ref bestToken);
            if (bestToken is not null)
            {
                score += bestPartial;
                matchedScratch[matchedCount++] = bestToken;
            }
        }

        return (score, matchedCount);
    }
}
