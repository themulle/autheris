namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>The closed set of fields the index scores separately (BM25F). Not user-extensible.</summary>
public enum Bm25Field
{
    TechnicalName = 0,
    DisplayName = 1,
    TagsAndOwner = 2,
    ShortDescription = 3,
    LongDescription = 4,

    /// <summary>Search terms a table declares (dbt <c>meta.search_terms</c>); table-level, weighted like the display name.</summary>
    SearchTerms = 5,
    ColumnNames = 6,
    ColumnDescriptions = 7,

    /// <summary>
    /// Labels of the glossary terms bound to columns, weighted like column names. They score only their own table: they are part of no corpus
    /// statistic, so a term on a column a caller cannot see never moves another table.
    /// </summary>
    ColumnTerms = 8,
}

/// <summary>Internal field weights of the catalog search ranking (values of the removed <c>FieldWeights</c> option).</summary>
public static class CatalogSearchFieldWeights
{
    /// <summary>Number of scored fields; the memory per document is bounded by this constant.</summary>
    public const int FieldCount = 9;

    /// <summary>Default weights in <see cref="Bm25Field"/> order.</summary>
    public static IReadOnlyList<double> Default { get; } = [10.0, 8.0, 5.0, 3.0, 2.0, 8.0, 2.0, 1.0, 2.0];
}

/// <summary>One table as per-field texts for <see cref="Bm25SearchIndex"/>.</summary>
public sealed record Bm25Document(
    TableIdentifier TableId,
    string TechnicalName = "",
    string DisplayName = "",
    string TagsAndOwner = "",
    string ShortDescription = "",
    string LongDescription = "",
    string ColumnNames = "",
    string ColumnDescriptions = "",
    string SearchTerms = "",
    string ColumnTerms = "")
{
    internal string TextOf(int field) => (Bm25Field)field switch
    {
        Bm25Field.TechnicalName => TechnicalName,
        Bm25Field.DisplayName => DisplayName,
        Bm25Field.TagsAndOwner => TagsAndOwner,
        Bm25Field.ShortDescription => ShortDescription,
        Bm25Field.LongDescription => LongDescription,
        Bm25Field.SearchTerms => SearchTerms,
        Bm25Field.ColumnNames => ColumnNames,
        Bm25Field.ColumnDescriptions => ColumnDescriptions,
        Bm25Field.ColumnTerms => ColumnTerms,
        _ => string.Empty,
    };
}

/// <summary>
/// Thread-safe immutable Okapi BM25F index with weighted per-field scoring, incremental delta segments, and tombstones.
/// Uses the Robertson-Sparck Jones IDF formula with smoothing.
/// </summary>
/// <remarks>
/// Memory layout (issue #1802): every distinct token is stored once in a term table and documents hold compact sorted term-id
/// arrays per field instead of one string-keyed dictionary per field, so a token repeated across thousands of tables costs four
/// bytes per occurrence instead of a string and a dictionary entry.
/// </remarks>
public sealed partial class Bm25SearchIndex
{
    private const double K1 = 1.5;
    private const double B = 0.75;
    private const int FirstColumnField = (int)Bm25Field.ColumnNames;

    /// <summary>The fields with corpus statistics end here; <see cref="Bm25Field.ColumnTerms"/> has none.</summary>
    private const int StatisticFields = (int)Bm25Field.ColumnTerms;
    private const int SearchTermsField = (int)Bm25Field.SearchTerms;

    /// <summary>Query tokens shorter than this match whole words only.</summary>
    public const int MinPartialMatchLength = 4;

    /// <summary>Indexed tokens one query token may expand to (bounds the cost of a query).</summary>
    public const int MaxPartialExpansions = 32;

    /// <summary>Query tokens scored per search; further tokens are ignored (availability bound).</summary>
    public const int MaxQueryTerms = 64;

    /// <summary>A partial match scores this fraction of a whole-word match of the same field statistics.</summary>
    private const double PartialMatchFactor = 0.4;

    /// <summary>
    /// With German word forms on, a partial match whose remaining parts are words of the visible corpus is a compound part and scores
    /// this fraction (still below a whole-word match).
    /// </summary>
    private const double CompoundPartMatchFactor = 0.8;

    private const int NoTerm = -1;

    /// <summary>
    /// One tokenized table. <see cref="TermIds"/> holds the distinct term ids of every field, each field's range sorted ascending;
    /// field <c>f</c> occupies <c>[FieldStarts[f], FieldStarts[f + 1])</c> and <see cref="TermFrequencies"/> is parallel to it.
    /// </summary>
    private sealed class IndexedDocument(
        TableIdentifier tableId,
        int[] termIds,
        int[] termFrequencies,
        int[] fieldStarts,
        int[] fieldLengths,
        bool hasTokens)
    {
        public TableIdentifier TableId { get; } = tableId;

        public int[] TermIds { get; } = termIds;

        public int[] TermFrequencies { get; } = termFrequencies;

        public int[] FieldStarts { get; } = fieldStarts;

        public int[] FieldLengths { get; } = fieldLengths;

        public bool HasTokens { get; } = hasTokens;

        public static IndexedDocument Empty(TableIdentifier tableId) =>
            new(tableId, [], [], new int[CatalogSearchFieldWeights.FieldCount + 1], new int[CatalogSearchFieldWeights.FieldCount], hasTokens: false);

        public int FieldTermCount(int field) => FieldStarts[field + 1] - FieldStarts[field];

        /// <summary>The term frequency of <paramref name="termId"/> in <paramref name="field"/>, or 0.</summary>
        public int TermFrequency(int field, int termId)
        {
            int start = FieldStarts[field];
            int count = FieldStarts[field + 1] - start;
            if (count == 0) return 0;

            int at = Array.BinarySearch(TermIds, start, count, termId);
            return at >= 0 ? TermFrequencies[at] : 0;
        }
    }

    /// <summary>
    /// Token to term id (OrdinalIgnoreCase, like the statistics). The base table is filled while the base segment is built and is
    /// read-only afterwards; a delta table layers the tokens that only delta documents contain on top of it and is copied, never
    /// changed, when a later delta is applied, so every index version reads an immutable table.
    /// </summary>
    private sealed class TermTable
    {
        private readonly TermTable? _parent;
        private readonly int _offset;
        private readonly Dictionary<string, int> _ids;
        private readonly List<string> _terms;

        public TermTable()
        {
            _ids = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            _terms = [];
        }

        private TermTable(TermTable? parent, int offset, Dictionary<string, int> ids, List<string> terms)
        {
            _parent = parent;
            _offset = offset;
            _ids = ids;
            _terms = terms;
        }

        private int Count => _offset + _terms.Count;

        /// <summary>An empty layer over <paramref name="baseTable"/>.</summary>
        public static TermTable LayerOver(TermTable baseTable) =>
            new(baseTable, baseTable.Count, new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase), []);

        /// <summary>A copy of this layer that can take new tokens without changing this one.</summary>
        public TermTable CopyLayer() =>
            new(_parent, _offset, new Dictionary<string, int>(_ids, StringComparer.OrdinalIgnoreCase), [.. _terms]);

        public int Find(string token)
        {
            if (_parent is not null)
            {
                int inParent = _parent.Find(token);
                if (inParent != NoTerm) return inParent;
            }

            return _ids.TryGetValue(token, out var id) ? id : NoTerm;
        }

        public int GetOrAdd(string token)
        {
            int found = Find(token);
            if (found != NoTerm) return found;

            int id = Count;
            _ids.Add(token, id);
            _terms.Add(token);
            return id;
        }

        public string TermOf(int id) => id < _offset ? _parent!.TermOf(id) : _terms[id - _offset];

        public void TrimExcess()
        {
            _ids.TrimExcess();
            _terms.TrimExcess();
        }
    }

    private readonly IReadOnlyList<IndexedDocument> _baseDocuments;
    private readonly IReadOnlyDictionary<TableIdentifier, int> _baseTableToIndex;
    private readonly IReadOnlyDictionary<string, int> _baseTermDocCounts;
    private readonly IReadOnlyDictionary<string, int> _baseTableLevelTermCounts;
    private readonly IReadOnlySet<int> _baseTombstones;
    private readonly IReadOnlyDictionary<TableIdentifier, IndexedDocument> _deltaDocuments;
    private readonly IReadOnlyDictionary<string, int> _termDocCountDeltas;
    private readonly IReadOnlyDictionary<string, int> _tableLevelTermCountDeltas;
    private readonly TermTable _baseTerms;
    private readonly TermTable _terms;
    private readonly int _activeDocCount;
    private readonly long[] _totalFieldLengths;
    private readonly double[] _weights;
    private readonly CatalogSearchVocabulary _vocabularyRules;

    // Distinct indexed tokens ordered by (length, ordinal): partial matches prefer the tokens closest to the whole word.
    // The table-level vocabulary excludes tokens that occur only in column fields, so a caller with hidden columns
    // never gets an expansion (or a cap slot) taken by hidden column text.
    // Computed lazily on first unrestricted search so ApplyDelta stays O(changed tables).
    private string[]? _vocabulary;
    private string[]? _tableLevelVocabulary;

    /// <summary>Single-field convenience: the whole text is indexed as the short description.</summary>
    public Bm25SearchIndex(IEnumerable<(TableIdentifier TableId, string Content)> source)
        : this(source.Select(static x => new Bm25Document(x.TableId, ShortDescription: x.Content)))
    {
    }

    public Bm25SearchIndex(
        IEnumerable<Bm25Document> source,
        IReadOnlyList<double>? fieldWeights = null,
        CatalogSearchVocabulary? vocabulary = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        _weights = ValidateWeights(fieldWeights ?? CatalogSearchFieldWeights.Default);
        _vocabularyRules = vocabulary ?? CatalogSearchVocabulary.Default;

        var terms = new TermTable();
        var builder = new DocumentBuilder(_vocabularyRules);
        var documents = new List<IndexedDocument>();
        var baseTableToIndex = new Dictionary<TableIdentifier, int>();
        var termDocCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var tableLevelTermCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var totalFieldLengths = new long[CatalogSearchFieldWeights.FieldCount];

        foreach (var entry in source)
        {
            if (baseTableToIndex.TryGetValue(entry.TableId, out var priorIdx))
            {
                // Replace duplicate identifier cleanly so base segment never holds stale duplicate postings.
                var prior = documents[priorIdx];
                AdjustStats(prior, terms, termDocCounts, tableLevelTermCounts, totalFieldLengths, delta: -1);

                var replacement = builder.Build(entry, terms);
                if (replacement is null)
                {
                    baseTableToIndex.Remove(entry.TableId);
                    documents[priorIdx] = IndexedDocument.Empty(entry.TableId);
                    continue;
                }

                documents[priorIdx] = replacement;
                AdjustStats(replacement, terms, termDocCounts, tableLevelTermCounts, totalFieldLengths, delta: +1);
                continue;
            }

            var doc = builder.Build(entry, terms);
            if (doc is null) continue;

            baseTableToIndex[entry.TableId] = documents.Count;
            documents.Add(doc);
            AdjustStats(doc, terms, termDocCounts, tableLevelTermCounts, totalFieldLengths, delta: +1);
        }

        terms.TrimExcess();
        documents.TrimExcess();
        _baseDocuments = documents;
        _baseTableToIndex = baseTableToIndex;
        _baseTermDocCounts = termDocCounts;
        _baseTableLevelTermCounts = tableLevelTermCounts;
        _baseTombstones = new HashSet<int>();
        _deltaDocuments = new Dictionary<TableIdentifier, IndexedDocument>();
        _termDocCountDeltas = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        _tableLevelTermCountDeltas = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        _baseTerms = terms;
        _terms = terms;
        _activeDocCount = baseTableToIndex.Count;
        _totalFieldLengths = totalFieldLengths;
    }

    private Bm25SearchIndex(
        IReadOnlyList<IndexedDocument> baseDocuments,
        IReadOnlyDictionary<TableIdentifier, int> baseTableToIndex,
        IReadOnlyDictionary<string, int> baseTermDocCounts,
        IReadOnlyDictionary<string, int> baseTableLevelTermCounts,
        IReadOnlySet<int> baseTombstones,
        IReadOnlyDictionary<TableIdentifier, IndexedDocument> deltaDocuments,
        IReadOnlyDictionary<string, int> termDocCountDeltas,
        IReadOnlyDictionary<string, int> tableLevelTermCountDeltas,
        TermTable baseTerms,
        TermTable terms,
        int activeDocCount,
        long[] totalFieldLengths,
        double[] weights,
        CatalogSearchVocabulary vocabularyRules)
    {
        _baseDocuments = baseDocuments;
        _baseTableToIndex = baseTableToIndex;
        _baseTermDocCounts = baseTermDocCounts;
        _baseTableLevelTermCounts = baseTableLevelTermCounts;
        _baseTombstones = baseTombstones;
        _deltaDocuments = deltaDocuments;
        _termDocCountDeltas = termDocCountDeltas;
        _tableLevelTermCountDeltas = tableLevelTermCountDeltas;
        _baseTerms = baseTerms;
        _terms = terms;
        _activeDocCount = activeDocCount;
        _totalFieldLengths = totalFieldLengths;
        _weights = weights;
        _vocabularyRules = vocabularyRules;
    }

    private string[] GetVocabulary()
    {
        var cached = Volatile.Read(ref _vocabulary);
        if (cached is not null)
        {
            return cached;
        }

        var built = BuildVocabulary(_baseTermDocCounts, _termDocCountDeltas);
        return Interlocked.CompareExchange(ref _vocabulary, built, null) ?? built;
    }

    private string[] GetTableLevelVocabulary()
    {
        var cached = Volatile.Read(ref _tableLevelVocabulary);
        if (cached is not null)
        {
            return cached;
        }

        var built = BuildVocabulary(_baseTableLevelTermCounts, _tableLevelTermCountDeltas);
        return Interlocked.CompareExchange(ref _tableLevelVocabulary, built, null) ?? built;
    }

    public int ActiveDocumentCount => _activeDocCount;

    public int BaseDocumentCount => _baseTableToIndex.Count;

    public int TombstoneCount => _baseTombstones.Count;

    public int DeltaOperationCount => _baseTombstones.Count + _deltaDocuments.Count;

    public Bm25SearchIndex ApplyDelta(
        IEnumerable<(TableIdentifier TableId, string Content)> upserts,
        IEnumerable<TableIdentifier> removals)
    {
        ArgumentNullException.ThrowIfNull(upserts);
        return ApplyDelta(
            upserts.Select(static x => new Bm25Document(x.TableId, ShortDescription: x.Content)),
            removals);
    }

    public Bm25SearchIndex ApplyDelta(
        IEnumerable<Bm25Document> upserts,
        IEnumerable<TableIdentifier> removals)
    {
        ArgumentNullException.ThrowIfNull(upserts);
        ArgumentNullException.ThrowIfNull(removals);

        var removalSet = removals as HashSet<TableIdentifier> ?? [.. removals];
        var tombstones = new HashSet<int>(_baseTombstones);
        var deltaDocuments = new Dictionary<TableIdentifier, IndexedDocument>(_deltaDocuments);
        var termDeltas = new Dictionary<string, int>(_termDocCountDeltas, StringComparer.OrdinalIgnoreCase);
        var tableLevelTermDeltas = new Dictionary<string, int>(_tableLevelTermCountDeltas, StringComparer.OrdinalIgnoreCase);
        int activeDocCount = _activeDocCount;
        var totalFieldLengths = (long[])_totalFieldLengths.Clone();

        // Tokens new to the index go to a copied delta layer: this instance (and every reader of it) keeps its own table.
        var terms = ReferenceEquals(_terms, _baseTerms) ? TermTable.LayerOver(_baseTerms) : _terms.CopyLayer();
        var builder = new DocumentBuilder(_vocabularyRules);

        void RemoveActive(TableIdentifier id)
        {
            if (deltaDocuments.Remove(id, out var existingDelta))
            {
                activeDocCount--;
                AdjustStats(existingDelta, terms, termDeltas, tableLevelTermDeltas, totalFieldLengths, delta: -1);
                return;
            }

            if (_baseTableToIndex.TryGetValue(id, out int baseIdx) && tombstones.Add(baseIdx))
            {
                activeDocCount--;
                AdjustStats(_baseDocuments[baseIdx], terms, termDeltas, tableLevelTermDeltas, totalFieldLengths, delta: -1);
            }
        }

        foreach (var entry in upserts)
        {
            if (removalSet.Contains(entry.TableId))
            {
                continue;
            }

            RemoveActive(entry.TableId);

            var doc = builder.Build(entry, terms);
            if (doc is null)
            {
                continue;
            }

            deltaDocuments[entry.TableId] = doc;
            activeDocCount++;
            AdjustStats(doc, terms, termDeltas, tableLevelTermDeltas, totalFieldLengths, delta: +1);
        }

        foreach (var removedId in removalSet)
        {
            RemoveActive(removedId);
        }

        return new Bm25SearchIndex(
            _baseDocuments,
            _baseTableToIndex,
            _baseTermDocCounts,
            _baseTableLevelTermCounts,
            tombstones,
            deltaDocuments,
            termDeltas,
            tableLevelTermDeltas,
            _baseTerms,
            terms,
            activeDocCount,
            totalFieldLengths,
            _weights,
            _vocabularyRules);
    }

    private static string[] BuildVocabulary(
        IReadOnlyDictionary<string, int> baseCounts,
        IReadOnlyDictionary<string, int>? deltaCounts = null)
    {
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (term, count) in baseCounts)
        {
            int total = count + (deltaCounts?.GetValueOrDefault(term) ?? 0);
            if (total > 0) active.Add(term);
        }

        if (deltaCounts is not null)
        {
            foreach (var (term, delta) in deltaCounts)
            {
                if (!baseCounts.ContainsKey(term) && delta > 0) active.Add(term);
            }
        }

        return SortVocabulary(active);
    }

    private static string[] SortVocabulary(IEnumerable<string> tokens)
    {
        var array = tokens.ToArray();
        Array.Sort(array, static (a, b) =>
        {
            int byLength = a.Length.CompareTo(b.Length);
            return byLength != 0 ? byLength : string.CompareOrdinal(a, b);
        });
        return array;
    }

    /// <summary>
    /// Indexed tokens that contain <paramref name="term"/> (ordinal; tokens are already lower-cased invariantly by the tokenizer),
    /// shortest first, at most <see cref="MaxPartialExpansions"/>. Empty for tokens below <see cref="MinPartialMatchLength"/>.
    /// </summary>
    private static List<string> Expand(string term, string[] vocabulary)
    {
        var result = new List<string>();
        if (term.Length < MinPartialMatchLength) return result;

        foreach (var candidate in vocabulary)
        {
            if (candidate.Length <= term.Length) continue;
            if (candidate.Contains(term, StringComparison.Ordinal))
            {
                result.Add(candidate);
                if (result.Count >= MaxPartialExpansions) break;
            }
        }

        return result;
    }

    private sealed record QueryTermPlan(string Term, int TermId, double? Idf, List<(string Token, int TermId, double Idf, double Factor)> Expansions);

    /// <summary>Corpus statistics one query is scored against: document count, document frequency and expansion vocabulary.</summary>
    private sealed record CorpusStats(int DocCount, Func<string, int> DocumentFrequency, string[] Vocabulary);

    private static double? ComputeIdf(CorpusStats stats, string term)
    {
        int df = stats.DocumentFrequency(term);
        if (df <= 0) return null;

        // Robertson-Sparck Jones IDF with smoothing
        return Math.Log(1.0 + (stats.DocCount - df + 0.5) / (df + 0.5));
    }

    private QueryTermPlan[] BuildPlan(string[] queryTerms, CorpusStats stats, string[] vocabulary)
    {
        int count = Math.Min(queryTerms.Length, MaxQueryTerms);
        var plan = new QueryTermPlan[count];
        for (int i = 0; i < count; i++)
        {
            var term = queryTerms[i];
            double? idf = ComputeIdf(stats, term);
            var expansions = new List<(string Token, int TermId, double Idf, double Factor)>();
            foreach (var candidate in Expand(term, vocabulary))
            {
                if (ComputeIdf(stats, candidate) is { } expansionIdf)
                {
                    var factor = _vocabularyRules.GermanWordForms && IsCompoundPart(candidate, term, stats)
                        ? CompoundPartMatchFactor
                        : PartialMatchFactor;
                    expansions.Add((candidate, _terms.Find(candidate), expansionIdf, factor));
                }
            }

            plan[i] = new QueryTermPlan(term, _terms.Find(term), idf, expansions);
        }

        return plan;
    }

    private List<IndexedDocument> CollectVisibleDocuments(Func<TableIdentifier, bool>? isAllowed)
    {
        var visible = new List<IndexedDocument>(_activeDocCount);
        for (int i = 0; i < _baseDocuments.Count; i++)
        {
            var doc = _baseDocuments[i];
            if (_baseTombstones.Contains(i) || !doc.HasTokens || (isAllowed != null && !isAllowed(doc.TableId))) continue;
            visible.Add(doc);
        }

        foreach (var doc in _deltaDocuments.Values)
        {
            if (!doc.HasTokens || (isAllowed != null && !isAllowed(doc.TableId))) continue;
            visible.Add(doc);
        }

        return visible;
    }

    /// <summary>
    /// Statistics over the visible documents only: document count, field lengths, document frequency and expansion
    /// vocabulary. Restricted documents therefore cannot move a visible document's score, its rank or its partial matches.
    /// </summary>
    private (CorpusStats Full, CorpusStats TableLevel, double[] AvgFieldLength) BuildVisibleStats(
        List<IndexedDocument> visible,
        string[] queryTerms,
        Func<TableIdentifier, bool>? isColumnRestricted,
        string[] corpusVocabulary)
    {
        var terms = queryTerms.Length > MaxQueryTerms ? queryTerms[..MaxQueryTerms] : queryTerms;
        var relevantTokens = new List<string>();
        foreach (var token in corpusVocabulary)
        {
            if (IsRelevantToken(token, terms))
            {
                relevantTokens.Add(token);
            }
        }

        if (_vocabularyRules.GermanWordForms)
        {
            AddCompoundSideWords(relevantTokens, terms);
        }

        var totals = new long[CatalogSearchFieldWeights.FieldCount];
        if (relevantTokens.Count == 0)
        {
            return (
                new CorpusStats(visible.Count, static _ => 0, []),
                new CorpusStats(visible.Count, static _ => 0, []),
                new double[CatalogSearchFieldWeights.FieldCount]);
        }

        // Relevant tokens by term id; every vocabulary token is held by the term table (the vocabulary comes from indexed documents).
        int relevantCount = relevantTokens.Count;
        var relevantIds = new int[relevantCount];
        var relevantByTermId = new Dictionary<int, int>(relevantCount);
        for (int r = 0; r < relevantCount; r++)
        {
            relevantIds[r] = _terms.Find(relevantTokens[r]);
            if (relevantIds[r] != NoTerm) relevantByTermId.TryAdd(relevantIds[r], r);
        }

        var df = new int[relevantCount];
        var lastSeenInDocument = new int[relevantCount];
        var inAnyField = new bool[relevantCount];
        var inTableLevelField = new bool[relevantCount];
        int documentNumber = 0;

        void Count(int r, int field)
        {
            if (lastSeenInDocument[r] != documentNumber)
            {
                lastSeenInDocument[r] = documentNumber;
                df[r]++;
            }

            inAnyField[r] = true;
            if (field < FirstColumnField) inTableLevelField[r] = true;
        }

        foreach (var doc in visible)
        {
            documentNumber++;

            // Fields the caller cannot see are not scored, so they must not feed any statistic either.
            int fieldLimit = isColumnRestricted != null && isColumnRestricted(doc.TableId) ? FirstColumnField : StatisticFields;
            for (int f = 0; f < fieldLimit; f++)
            {
                totals[f] += doc.FieldLengths[f];
                int fieldTermCount = doc.FieldTermCount(f);
                if (fieldTermCount == 0) continue;

                if (relevantCount <= fieldTermCount)
                {
                    for (int r = 0; r < relevantCount; r++)
                    {
                        if (relevantIds[r] != NoTerm && doc.TermFrequency(f, relevantIds[r]) > 0) Count(r, f);
                    }
                }
                else
                {
                    for (int at = doc.FieldStarts[f]; at < doc.FieldStarts[f + 1]; at++)
                    {
                        if (relevantByTermId.TryGetValue(doc.TermIds[at], out int r)) Count(r, f);
                    }
                }
            }
        }

        var avg = new double[CatalogSearchFieldWeights.FieldCount];
        for (int f = 0; f < avg.Length; f++)
        {
            avg[f] = visible.Count == 0 ? 0.0 : (double)totals[f] / visible.Count;
        }

        var dfByToken = new Dictionary<string, int>(relevantCount, StringComparer.OrdinalIgnoreCase);
        var vocabAll = new List<string>(relevantCount);
        var vocabTableLevel = new List<string>(relevantCount);
        for (int r = 0; r < relevantCount; r++)
        {
            if (df[r] > 0) dfByToken[relevantTokens[r]] = df[r];
            if (inAnyField[r]) vocabAll.Add(relevantTokens[r]);
            if (inTableLevelField[r]) vocabTableLevel.Add(relevantTokens[r]);
        }

        Func<string, int> dfOf = t => dfByToken.GetValueOrDefault(t);
        return (
            new CorpusStats(visible.Count, dfOf, SortVocabulary(vocabAll)),
            new CorpusStats(visible.Count, dfOf, SortVocabulary(vocabTableLevel)),
            avg);
    }

    private static bool IsRelevantToken(string token, string[] queryTerms)
    {
        foreach (var term in queryTerms)
        {
            if (string.Equals(token, term, StringComparison.OrdinalIgnoreCase)) return true;
            if (term.Length >= MinPartialMatchLength && token.Length > term.Length && token.Contains(term, StringComparison.Ordinal)) return true;
        }

        return false;
    }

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

    private static double[] ValidateWeights(IReadOnlyList<double> weights)
    {
        if (weights.Count != CatalogSearchFieldWeights.FieldCount)
        {
            throw new ArgumentException($"Exactly {CatalogSearchFieldWeights.FieldCount} field weights are required.", nameof(weights));
        }

        var copy = new double[weights.Count];
        for (int i = 0; i < copy.Length; i++)
        {
            if (!double.IsFinite(weights[i]) || weights[i] <= 0.0)
            {
                throw new ArgumentException("Field weights must be positive finite numbers.", nameof(weights));
            }

            copy[i] = weights[i];
        }

        return copy;
    }

    /// <param name="isAllowed">Table visibility filter.</param>
    /// <param name="isColumnRestricted">Tables for which the caller cannot see every column: only the table-level fields
    /// (not column names or column descriptions) contribute to the score, so hidden column text cannot move the ranking.</param>
    public IReadOnlyList<(TableIdentifier TableId, double Score, IReadOnlyList<string> MatchedTerms)> Search(
        string query,
        int topK = 25,
        Func<TableIdentifier, bool>? isAllowed = null,
        Func<TableIdentifier, bool>? isColumnRestricted = null) =>
        SearchRanked(query, topK, isAllowed, isColumnRestricted).ConvertAll(static h => (h.TableId, h.Score, h.MatchedTerms));

    /// <summary><see cref="Search"/> with the rank of every hit. The rank counts the tables that score higher without their column terms, so a term
    /// bound to a column of one table never changes the rank of another one.</summary>
    internal List<(TableIdentifier TableId, double Score, IReadOnlyList<string> MatchedTerms, int Rank)> SearchRanked(
        string query,
        int topK,
        Func<TableIdentifier, bool>? isAllowed,
        Func<TableIdentifier, bool>? isColumnRestricted)
    {
        var queryTerms = SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false, _vocabularyRules);
        if (queryTerms.Length == 0 || _activeDocCount == 0) return [];

        // Authorization filtering happens before any corpus statistic is read: document count, field lengths, document
        // frequency and expansion vocabulary come from the visible documents and visible fields only when anything is hidden or column-restricted.
        var visible = CollectVisibleDocuments(isAllowed);
        if (visible.Count == 0) return [];

        // Tables with denied columns are scored on their table-level fields only; they are resolved once so the
        // statistics and the scoring agree on which tables are restricted.
        HashSet<TableIdentifier>? restrictedTables = null;
        if (isColumnRestricted != null)
        {
            foreach (var doc in visible)
            {
                if (isColumnRestricted(doc.TableId)) (restrictedTables ??= []).Add(doc.TableId);
            }

            isColumnRestricted = restrictedTables is null ? null : restrictedTables.Contains;
        }

        CorpusStats fullStats;
        CorpusStats tableLevelStats;
        var avgFieldLength = new double[CatalogSearchFieldWeights.FieldCount];
        if (visible.Count == _activeDocCount && restrictedTables is null)
        {
            for (int f = 0; f < avgFieldLength.Length; f++)
            {
                avgFieldLength[f] = (double)_totalFieldLengths[f] / visible.Count;
            }

            int GlobalDf(string t) => _baseTermDocCounts.GetValueOrDefault(t) + _termDocCountDeltas.GetValueOrDefault(t);
            fullStats = new CorpusStats(visible.Count, GlobalDf, GetVocabulary());
            tableLevelStats = new CorpusStats(visible.Count, GlobalDf, GetTableLevelVocabulary());
        }
        else
        {
            (fullStats, tableLevelStats, avgFieldLength) = BuildVisibleStats(visible, queryTerms, isColumnRestricted, GetVocabulary());
        }

        var fullPlan = BuildPlan(queryTerms, fullStats, fullStats.Vocabulary);
        var columnTerms = PlanColumnTerms(fullPlan, fullStats);
        if (columnTerms is null && !Array.Exists(fullPlan, static e => e.Idf.HasValue || e.Expansions.Count > 0))
        {
            return [];
        }

        var tableLevelPlan = isColumnRestricted != null ? BuildPlan(queryTerms, tableLevelStats, tableLevelStats.Vocabulary) : fullPlan;

        var hits = new List<ScoredDocument>();
        var matchedScratch = new string[fullPlan.Length];
        for (int i = 0; i < visible.Count; i++)
        {
            ScoreDocument(visible[i], i, fullPlan, tableLevelPlan, columnTerms, avgFieldLength, _weights, isColumnRestricted, matchedScratch, hits);
        }

        // Highest score first; equal scores keep the document order (the order a stable sort by descending score gives).
        hits.Sort(static (a, b) =>
        {
            int byScore = b.Score.CompareTo(a.Score);
            return byScore != 0 ? byScore : a.Ordinal.CompareTo(b.Ordinal);
        });

        var baseOrder = columnTerms is null ? null : BaseOrder(hits);
        var results = new List<(TableIdentifier TableId, double Score, IReadOnlyList<string> MatchedTerms, int Rank)>(Math.Min(Math.Max(topK, 0), hits.Count));
        for (int i = 0; i < hits.Count; i++)
        {
            var hit = hits[i];
            int rank = baseOrder is null ? i : RankOf(baseOrder, hit);
            if (rank >= topK) break;
            results.Add((hit.TableId, hit.Score, hit.MatchedTerms, rank));
        }

        return results;
    }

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

    /// <summary>Tokenizes documents into the compact layout; its buffers are reused across the documents of one build.</summary>
    private sealed class DocumentBuilder(CatalogSearchVocabulary vocabulary)
    {
        private readonly Dictionary<int, int> _fieldFrequencies = [];
        private readonly List<int> _ids = [];
        private readonly List<int> _frequencies = [];
        private int[] _sortBuffer = new int[64];

        public IndexedDocument? Build(Bm25Document entry, TermTable terms)
        {
            _ids.Clear();
            _frequencies.Clear();
            var starts = new int[CatalogSearchFieldWeights.FieldCount + 1];
            var lengths = new int[CatalogSearchFieldWeights.FieldCount];
            bool any = false;

            for (int f = 0; f < CatalogSearchFieldWeights.FieldCount; f++)
            {
                starts[f] = _ids.Count;
                var text = entry.TextOf(f);
                if (string.IsNullOrWhiteSpace(text)) continue;

                var tokens = SmartSchemaTokenizer.Tokenize(text, expandAbbreviations: true, vocabulary);
                if (tokens.Length == 0) continue;

                _fieldFrequencies.Clear();
                foreach (var t in tokens)
                {
                    int id = terms.GetOrAdd(t);
                    _fieldFrequencies[id] = _fieldFrequencies.GetValueOrDefault(id) + 1;
                }

                int distinct = _fieldFrequencies.Count;
                if (_sortBuffer.Length < distinct) _sortBuffer = new int[Math.Max(distinct, _sortBuffer.Length * 2)];
                _fieldFrequencies.Keys.CopyTo(_sortBuffer, 0);
                Array.Sort(_sortBuffer, 0, distinct);
                for (int i = 0; i < distinct; i++)
                {
                    _ids.Add(_sortBuffer[i]);
                    _frequencies.Add(_fieldFrequencies[_sortBuffer[i]]);
                }

                lengths[f] = tokens.Length;
                any = true;
            }

            starts[CatalogSearchFieldWeights.FieldCount] = _ids.Count;
            return any
                ? new IndexedDocument(entry.TableId, [.. _ids], [.. _frequencies], starts, lengths, hasTokens: true)
                : null;
        }
    }

    private static void AdjustStats(
        IndexedDocument doc,
        TermTable terms,
        Dictionary<string, int> termCounts,
        Dictionary<string, int> tableLevelTermCounts,
        long[] totalFieldLengths,
        int delta)
    {
        if (!doc.HasTokens) return;

        var seenAll = new HashSet<int>();
        var seenTableLevel = new HashSet<int>();

        for (int f = 0; f < StatisticFields; f++)
        {
            totalFieldLengths[f] += delta * (long)doc.FieldLengths[f];

            bool isTableLevel = f < FirstColumnField;
            for (int at = doc.FieldStarts[f]; at < doc.FieldStarts[f + 1]; at++)
            {
                int termId = doc.TermIds[at];
                if (seenAll.Add(termId))
                {
                    AddCountDelta(termCounts, terms.TermOf(termId), delta);
                }

                if (isTableLevel && seenTableLevel.Add(termId))
                {
                    AddCountDelta(tableLevelTermCounts, terms.TermOf(termId), delta);
                }
            }
        }
    }

    private static void AddCountDelta(Dictionary<string, int> counts, string term, int delta)
    {
        int updated = counts.GetValueOrDefault(term) + delta;
        if (updated == 0)
        {
            counts.Remove(term);
        }
        else
        {
            counts[term] = updated;
        }
    }
}
