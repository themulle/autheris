namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Model;

/// <summary>
/// Per-caller verification of a catalog search candidate. The search index is built from the whole table (every column name and
/// description) and its vectors from the same text, so a candidate may match only through metadata the caller cannot see. The
/// caller-projected <see cref="DiscoveryObject"/> (the one describe_dataset is built from) lists exactly the visible columns and texts;
/// a candidate of a column-restricted table is kept only when the query matches that projection lexically. A vector-only candidate
/// of such a table is dropped: its similarity was computed from hidden text, so it cannot be told apart from a hidden-text match.
/// A table with nothing hidden from the caller needs no verification.
/// </summary>
internal static class DiscoveryVisibleTextMatcher
{
    // A visible token shorter than this never matches by being contained in a longer query word.
    private const int MinContainedTokenLength = 4;

    /// <summary>True when the caller sees less than the table holds: a column removed (no access, or discovery-hidden) or a column text withheld.</summary>
    public static bool IsRestricted(TableMetadata table, DiscoveryObject projected)
    {
        if (projected.HiddenTextColumns.Count > 0)
        {
            return true;
        }

        // Runs for every search candidate: a membership scan instead of a name set per call. The projected columns follow the source
        // order, so the scan starting after the previous hit finds the next column at once; any order is still answered correctly.
        var next = 0;
        foreach (var column in table.Columns)
        {
            if (!HasVisibleColumn(projected.Columns, column.ColumnName, ref next))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasVisibleColumn(IReadOnlyList<DiscoveryColumn> columns, string name, ref int next)
    {
        var count = columns.Count;
        for (var offset = 0; offset < count; offset++)
        {
            var i = (next + offset) % count;
            var column = columns[i];
            if (DiscoveryColumnVisibility.IsVisible(column.State) && string.Equals(column.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                next = i + 1;
                return true;
            }
        }

        return false;
    }

    /// <summary>The whole query as a substring of any caller-visible text (identifier, table text, tags, visible columns).</summary>
    public static bool ContainsQuery(TableMetadata table, DiscoveryObject projected, string query)
    {
        foreach (var field in VisibleFields(table, projected))
        {
            if (field.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Shared visibility verifier for listing text filters: unrestricted objects keep their metadata match; restricted ones require a visible-field match.</summary>
    public static bool MatchesVisibleSearch(TableMetadata table, DiscoveryObject projected, string query) =>
        !IsRestricted(table, projected) || ContainsQuery(table, projected, query) || MatchesAnyTerm(table, projected, query);

    /// <summary>Direct-only variant of <see cref="MatchesVisibleSearch"/> (excludes source_description / source_meta).</summary>
    public static bool MatchesDirectVisibleSearch(TableMetadata table, DiscoveryObject projected, string query) =>
        !IsRestricted(table, projected) || ContainsDirectQuery(table, projected, query) || MatchesAnyDirectTerm(table, projected, query);

    /// <summary>True when <paramref name="query"/> matches an always-visible table-level field (never hidden by column restrictions).</summary>
    public static bool MatchesAlwaysVisibleTableLevel(TableMetadata table, string query, bool includeSourceText)
    {
        if (ContainsFieldMatch(TableLevelDirectFields(table), query))
        {
            return true;
        }

        var terms = SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false);
        if (terms.Length > 0 && CountMatchingFieldTerms(terms, TableLevelDirectFields(table)) > 0)
        {
            return true;
        }

        if (!includeSourceText)
        {
            return false;
        }

        if (ContainsFieldMatch(DiscoveryTextSanitizer.EnumerateSearchableSourceText(table.Table.SourceDescription, table.Table.SourceMeta), query))
        {
            return true;
        }

        return terms.Length > 0 &&
               CountMatchingFieldTerms(terms, DiscoveryTextSanitizer.EnumerateSearchableSourceText(table.Table.SourceDescription, table.Table.SourceMeta)) > 0;
    }

    /// <summary>Term-based match over non-hidden table and column text, using the same tokenizer as the catalog search index.</summary>
    public static bool MatchesNonHiddenTextTerms(TableMetadata table, string query) =>
        ContainsNonHiddenText(table, query) || NonHiddenTermMatchCount(table, query) > 0;

    /// <summary>Direct-only term/substring match over non-hidden table and column text (excluding source_description / source_meta).</summary>
    public static bool MatchesDirectNonHiddenTextTerms(TableMetadata table, string query) =>
        ContainsFieldMatch(DirectNonHiddenFields(table), query) || DirectNonHiddenTermMatchCount(table, query) > 0;

    /// <summary>The number of query terms that match non-hidden table/column text.</summary>
    public static int NonHiddenTermMatchCount(TableMetadata table, string query)
    {
        var terms = SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false);
        if (terms.Length == 0)
        {
            return ContainsNonHiddenText(table, query) ? 1 : 0;
        }

        return CountMatchingFieldTerms(terms, NonHiddenFields(table));
    }

    /// <summary>The number of query terms that match direct non-hidden table/column text (excluding source_description / source_meta).</summary>
    public static int DirectNonHiddenTermMatchCount(TableMetadata table, string query)
    {
        var terms = SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false);
        if (terms.Length == 0)
        {
            return ContainsFieldMatch(DirectNonHiddenFields(table), query) ? 1 : 0;
        }

        return CountMatchingFieldTerms(terms, DirectNonHiddenFields(table));
    }

    private static bool ContainsNonHiddenText(TableMetadata table, string query) =>
        ContainsFieldMatch(NonHiddenFields(table), query);

    private static bool ContainsDirectQuery(TableMetadata table, DiscoveryObject projected, string query) =>
        ContainsFieldMatch(VisibleFields(table, projected, includeSourceText: false), query);

    private static bool ContainsFieldMatch(IEnumerable<string> fields, string query)
    {
        foreach (var field in fields)
        {
            if (field.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    // Counts the query terms that match a token of any of the fields. Each field is tokenized once per catalog text through the shared
    // token cache (the tokens of a text never depend on the caller); which fields count is decided here, per request, by the caller's
    // field enumeration. The union of the per-field tokens equals the tokens of the joined field text, so the count is the same.
    private static int CountMatchingFieldTerms(string[] terms, IEnumerable<string> fields)
    {
        Span<bool> matched = terms.Length <= 64 ? stackalloc bool[terms.Length] : new bool[terms.Length];
        var count = 0;
        foreach (var field in fields)
        {
            var tokens = DiscoveryFieldTokenCache.TokensOf(field);
            if (tokens.Length == 0)
            {
                continue;
            }

            for (var i = 0; i < terms.Length; i++)
            {
                if (!matched[i] && DiscoveryFieldTokenCache.AnyTokenMatches(tokens, terms[i], MinContainedTokenLength))
                {
                    matched[i] = true;
                    if (++count == terms.Length)
                    {
                        return count;
                    }
                }
            }
        }

        return count;
    }

    private static IEnumerable<string> TableLevelDirectFields(TableMetadata table)
    {
        if (!string.IsNullOrWhiteSpace(table.Identifier.TableName)) yield return table.Identifier.TableName;
        if (!string.IsNullOrWhiteSpace(table.Identifier.Domain)) yield return table.Identifier.Domain;
        if (!string.IsNullOrWhiteSpace(table.Identifier.Schema)) yield return table.Identifier.Schema;
        if (!string.IsNullOrWhiteSpace(table.Table.Description)) yield return table.Table.Description;
        if (table.Table.Texts.Entries.Count > 0)
        {
            foreach (var entry in table.Table.Texts.Entries.Values)
            {
                if (!string.IsNullOrWhiteSpace(entry.Description)) yield return entry.Description;
            }
        }

        // Issue #1753: the metrics of a semantic model are model-level text, shown to every caller who can discover the model.
        foreach (var metric in table.SemanticMetrics)
        {
            foreach (var text in Semantic.SemanticMetricSearch.AllTexts(metric))
            {
                yield return text;
            }
        }
    }

    private static IEnumerable<string> DirectNonHiddenFields(TableMetadata table)
    {
        foreach (var field in TableLevelDirectFields(table))
        {
            yield return field;
        }

        foreach (var col in table.Columns)
        {
            if (col.DiscoveryHidden) continue;
            if (!string.IsNullOrWhiteSpace(col.ColumnName)) yield return col.ColumnName;
            if (!string.IsNullOrWhiteSpace(col.Description)) yield return col.Description;
            if (col.Texts.Entries.Count > 0)
            {
                foreach (var entry in col.Texts.Entries.Values)
                {
                    if (!string.IsNullOrWhiteSpace(entry.Description)) yield return entry.Description;
                }
            }
        }
    }

    private static IEnumerable<string> NonHiddenFields(TableMetadata table)
    {
        foreach (var field in DirectNonHiddenFields(table))
        {
            yield return field;
        }

        foreach (var sourceText in DiscoveryTextSanitizer.EnumerateSearchableSourceText(
            table.Table.SourceDescription, table.Table.SourceMeta))
        {
            yield return sourceText;
        }
    }

    /// <summary>At least one query term matches a token of the caller-visible text, with the same tokenization the index uses.</summary>
    public static bool MatchesAnyTerm(TableMetadata table, DiscoveryObject projected, string query) =>
        VisibleTermMatchCount(table, projected, query) > 0;

    /// <summary>At least one query term matches a token of the direct caller-visible text (excluding source_description / source_meta).</summary>
    public static bool MatchesAnyDirectTerm(TableMetadata table, DiscoveryObject projected, string query) =>
        DirectVisibleTermMatchCount(table, projected, query) > 0;

    /// <summary>The number of query terms that match the caller-visible text; a score that never depends on hidden text.</summary>
    public static int VisibleTermMatchCount(TableMetadata table, DiscoveryObject projected, string query) =>
        VisibleTermMatchCountCore(table, projected, query, includeSourceText: true);

    /// <summary>The number of query terms that match direct caller-visible text (excluding source_description / source_meta).</summary>
    public static int DirectVisibleTermMatchCount(TableMetadata table, DiscoveryObject projected, string query) =>
        VisibleTermMatchCountCore(table, projected, query, includeSourceText: false);

    private static int VisibleTermMatchCountCore(TableMetadata table, DiscoveryObject projected, string query, bool includeSourceText)
    {
        var terms = SmartSchemaTokenizer.Tokenize(query, expandAbbreviations: false);
        return terms.Length == 0
            ? 0
            : CountMatchingFieldTerms(terms, VisibleFields(table, projected, includeSourceText));
    }

    private static IEnumerable<string> VisibleFields(TableMetadata table, DiscoveryObject projected, bool includeSourceText = true)
    {
        if (!string.IsNullOrWhiteSpace(table.Identifier.Domain)) yield return table.Identifier.Domain;
        if (!string.IsNullOrWhiteSpace(table.Identifier.Schema)) yield return table.Identifier.Schema;
        if (!string.IsNullOrWhiteSpace(table.Identifier.TableName)) yield return table.Identifier.TableName;
        if (!string.IsNullOrWhiteSpace(projected.DisplayName)) yield return projected.DisplayName;
        if (!string.IsNullOrWhiteSpace(projected.Description)) yield return projected.Description;
        if (includeSourceText)
        {
            if (!string.IsNullOrWhiteSpace(projected.SourceDescription)) yield return projected.SourceDescription;
            if (projected.SourceMeta is { Count: > 0 })
            {
                foreach (var value in projected.SourceMeta.Values)
                {
                    if (!string.IsNullOrWhiteSpace(value))
                    {
                        yield return value;
                    }
                }
            }
        }
        if (!string.IsNullOrWhiteSpace(table.Table.DisplayName)) yield return table.Table.DisplayName;
        if (!string.IsNullOrWhiteSpace(table.Table.Description)) yield return table.Table.Description;

        foreach (var tag in projected.Tags)
        {
            yield return tag;
        }

        if (table.Table.Texts is not null)
        {
            foreach (var entry in table.Table.Texts.Entries.Values)
            {
                if (!string.IsNullOrWhiteSpace(entry.DisplayName)) yield return entry.DisplayName;
                if (!string.IsNullOrWhiteSpace(entry.Description)) yield return entry.Description;
                if (!string.IsNullOrWhiteSpace(entry.LongDescription)) yield return entry.LongDescription;
            }
        }

        foreach (var metric in table.SemanticMetrics)
        {
            foreach (var text in Semantic.SemanticMetricSearch.AllTexts(metric))
            {
                yield return text;
            }
        }

        // The projected columns are the source columns minus the discovery-hidden ones, in the same order: walk both in one pass.
        var sourceIndex = 0;
        foreach (var column in projected.Columns)
        {
            TableColumn? source = null;
            while (sourceIndex < table.Columns.Count)
            {
                var candidate = table.Columns[sourceIndex++];
                if (string.Equals(candidate.ColumnName, column.Name, StringComparison.OrdinalIgnoreCase))
                {
                    source = candidate;
                    break;
                }
            }

            if (!DiscoveryColumnVisibility.IsVisible(column.State))
            {
                continue;
            }

            yield return column.Name;
            yield return column.DataType;
            if (projected.HiddenTextColumns.Contains(column.Name))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(column.DisplayName)) yield return column.DisplayName;
            if (!string.IsNullOrWhiteSpace(column.Description)) yield return column.Description;
            if (!string.IsNullOrWhiteSpace(column.LongDescription)) yield return column.LongDescription;

            if (source?.Texts is not null)
            {
                foreach (var entry in source.Texts.Entries.Values)
                {
                    if (!string.IsNullOrWhiteSpace(entry.DisplayName)) yield return entry.DisplayName;
                    if (!string.IsNullOrWhiteSpace(entry.Description)) yield return entry.Description;
                }
            }
        }
    }
}
