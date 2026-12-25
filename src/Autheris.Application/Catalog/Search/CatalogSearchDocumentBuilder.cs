namespace Autheris.Application.Catalog.Search;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Builds scrubbed searchable document text and inferred foreign-key relationships for a catalog table.
/// </summary>
internal static class CatalogSearchDocumentBuilder
{
    private const int SourceRedactionCacheMaxEntries = 64;
    private static readonly ConcurrentDictionary<string, string> SourceRedactionCache = new(StringComparer.Ordinal);

    private static string RedactSourceText(string text)
    {
        if (SourceRedactionCache.TryGetValue(text, out var cached))
        {
            return cached;
        }

        var redacted = SecretScrubber.Redact(text);
        if (SourceRedactionCache.Count >= SourceRedactionCacheMaxEntries)
        {
            SourceRedactionCache.Clear();
        }

        SourceRedactionCache.TryAdd(text, redacted);
        return redacted;
    }

    public static string BuildScrubbedDocumentText(TableMetadata t, IReadOnlySet<string>? hiddenTextColumns = null) =>
        BuildDocuments(t, hiddenTextColumns).CombinedText;

    /// <summary>
    /// Builds focused text for sentence embedding (table name, display name, descriptions, and column names),
    /// omitting verbose column descriptions so wide tables fit within typical 512-token model limits.
    /// </summary>
    public static string BuildEmbeddingText(TableMetadata t, IReadOnlySet<string>? hiddenTextColumns = null)
    {
        ArgumentNullException.ThrowIfNull(t);
        var sb = new StringBuilder(512);
        void Append(string? text, bool scrub = true)
        {
            if (!string.IsNullOrWhiteSpace(text))
                sb.Append(scrub ? SecretScrubber.Redact(text) : text).Append(' ');
        }

        Append($"{t.Identifier.Domain} {t.Identifier.Schema} {t.Identifier.TableName}", scrub: false);
        Append(t.Table.DisplayName);
        Append(t.Table.Description);
        Append(t.Table.LongDescription);
        foreach (var sourceText in DiscoveryTextSanitizer.EnumerateSearchableSourceText(
            t.Table.SourceDescription, t.Table.SourceMeta))
        {
            Append(RedactSourceText(sourceText), scrub: false);
        }
        foreach (var (_, entry) in t.Table.Texts.Entries)
        {
            Append(entry.DisplayName);
            Append(entry.Description);
            Append(entry.LongDescription);
        }
        // Labels of terms bound to columns stay out: a vector cannot be separated by what a caller may see.
        foreach (var term in Glossary.GlossaryTexts.TableSearchTexts(t)) Append(term);
        foreach (var c in t.Columns)
        {
            if (c.DiscoveryHidden) continue;
            Append(c.ColumnName, scrub: false);
            if (hiddenTextColumns is null || !hiddenTextColumns.Contains(c.ColumnName))
            {
                Append(c.DisplayName);
                foreach (var (_, colEntry) in c.Texts.Entries) Append(colEntry.DisplayName);
                foreach (var term in CatalogSearchTerms.OfColumn(c)) Append(term);
            }
        }
        foreach (var metric in t.SemanticMetrics)
        {
            Append(metric.Name, scrub: false);
            Append(metric.Label);
            Append(metric.ShortLabel);
        }
        return sb.ToString().Trim();
    }

    /// <param name="t">The table.</param>
    /// <param name="hiddenTextColumns">Columns whose texts are withheld from the index (their names stay).</param>
    /// <param name="ownerDisplayNames">Display names of the active owners of the table (never e-mail addresses or SIDs).</param>
    public static (Bm25Document Document, string CombinedText) BuildDocuments(
        TableMetadata t,
        IReadOnlySet<string>? hiddenTextColumns = null,
        IReadOnlyList<string>? ownerDisplayNames = null)
    {
        ArgumentNullException.ThrowIfNull(t);

        var fields = new StringBuilder[CatalogSearchFieldWeights.FieldCount];
        for (int i = 0; i < fields.Length; i++)
        {
            fields[i] = new StringBuilder(64);
        }

        var combined = new StringBuilder(1024);

        void Add(Bm25Field field, string? text, bool scrub = true)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return;
            }

            var value = scrub ? SecretScrubber.Redact(text) : text;
            fields[(int)field].Append(value).Append(' ');
            combined.Append(value).Append(' ');
        }

        // Technical names
        Add(Bm25Field.TechnicalName, $"{t.Identifier.Domain} {t.Identifier.Schema} {t.Identifier.TableName}", scrub: false);

        // Default language texts (scrubbed)
        Add(Bm25Field.DisplayName, t.Table.DisplayName);
        Add(Bm25Field.ShortDescription, t.Table.Description);
        Add(Bm25Field.LongDescription, t.Table.LongDescription);
        foreach (var sourceText in DiscoveryTextSanitizer.EnumerateSearchableSourceText(
            t.Table.SourceDescription, t.Table.SourceMeta))
        {
            Add(Bm25Field.LongDescription, RedactSourceText(sourceText), scrub: false);
        }

        // Issue #1901: domain, dataset tags and owner display names are shown with every table the caller can see.
        Add(Bm25Field.TagsAndOwner, t.Identifier.Domain, scrub: false);
        foreach (var tag in EffectiveTags(t))
        {
            Add(Bm25Field.TagsAndOwner, tag);
        }

        if (ownerDisplayNames is not null)
        {
            foreach (var owner in ownerDisplayNames)
            {
                Add(Bm25Field.TagsAndOwner, DiscoveryTextSanitizer.SanitizeText(owner, DiscoveryTextSanitizer.MaxDisplayNameRunes));
            }
        }

        // Issue #1901: search terms the table declares weigh like its display name.
        foreach (var term in Glossary.GlossaryTexts.TableSearchTexts(t))
        {
            Add(Bm25Field.SearchTerms, term);
        }

        // All table translation texts (scrubbed), each in the field of its source text
        foreach (var (_, entry) in t.Table.Texts.Entries)
        {
            Add(Bm25Field.DisplayName, entry.DisplayName);
            Add(Bm25Field.ShortDescription, entry.Description);
            Add(Bm25Field.LongDescription, entry.LongDescription);
        }

        // Columns: technical name, types and display names are names; descriptions are descriptions (scrubbed)
        foreach (var c in t.Columns)
        {
            if (c.DiscoveryHidden)
            {
                continue;
            }

            Add(Bm25Field.ColumnNames, $"{c.ColumnName} {c.DataType}", scrub: false);
            if (hiddenTextColumns is not null && hiddenTextColumns.Contains(c.ColumnName))
            {
                continue;
            }

            Add(Bm25Field.ColumnNames, c.DisplayName);
            Add(Bm25Field.ColumnDescriptions, c.Description);

            foreach (var (_, colEntry) in c.Texts.Entries)
            {
                Add(Bm25Field.ColumnNames, colEntry.DisplayName);
                Add(Bm25Field.ColumnDescriptions, colEntry.Description);
            }

            // Issue #1901: the search terms of a visible column rank like its name (column-level: not scored for restricted tables).
            foreach (var term in CatalogSearchTerms.OfColumn(c))
            {
                Add(Bm25Field.ColumnNames, term);
            }

            foreach (var label in Glossary.GlossaryTexts.OfColumn(t, c.ColumnName))
            {
                Add(Bm25Field.ColumnTerms, label);
            }
        }

        // Issue #1753: the metrics of a semantic model weigh like column display names; their descriptions like column descriptions.
        foreach (var metric in t.SemanticMetrics)
        {
            Add(Bm25Field.ColumnNames, metric.Name, scrub: false);
            Add(Bm25Field.ColumnNames, metric.Label);
            Add(Bm25Field.ColumnNames, metric.ShortLabel);
            foreach (var synonym in metric.Synonyms)
            {
                Add(Bm25Field.ColumnNames, synonym);
            }

            foreach (var group in metric.Group)
            {
                Add(Bm25Field.ColumnNames, group);
            }

            Add(Bm25Field.ColumnDescriptions, metric.Description);
        }

        var doc = new Bm25Document(
            t.Identifier,
            TechnicalName: fields[(int)Bm25Field.TechnicalName].ToString(),
            DisplayName: fields[(int)Bm25Field.DisplayName].ToString(),
            TagsAndOwner: fields[(int)Bm25Field.TagsAndOwner].ToString(),
            ShortDescription: fields[(int)Bm25Field.ShortDescription].ToString(),
            LongDescription: fields[(int)Bm25Field.LongDescription].ToString(),
            ColumnNames: fields[(int)Bm25Field.ColumnNames].ToString(),
            ColumnDescriptions: fields[(int)Bm25Field.ColumnDescriptions].ToString(),
            SearchTerms: fields[(int)Bm25Field.SearchTerms].ToString(),
            ColumnTerms: fields[(int)Bm25Field.ColumnTerms].ToString());

        return (doc, combined.ToString());
    }

    /// <summary>The dataset tags the catalog shows for <paramref name="t"/>: the persisted catalog tags, else the table tags; sanitized.</summary>
    internal static IReadOnlyList<string> EffectiveTags(TableMetadata t)
    {
        var projected = DiscoveryAccessMapper.ProjectedTags(t);
        return projected.Count > 0 ? projected : DiscoveryTextSanitizer.SanitizeTags(t.Table.Tags);
    }

    public static List<TableRelationship>? BuildForeignKeys(TableMetadata t)
    {
        var declaredKey = t.PrimaryKeyColumns;
        List<TableRelationship>? list = null;

        foreach (var col in t.Columns)
        {
            if (col.DiscoveryHidden || declaredKey.Contains(col.ColumnName, StringComparer.OrdinalIgnoreCase))
                continue;

            string? targetTable = null;
            string? targetCol = null;
            var fromMeta = false;

            if (col.Meta != null && col.Meta.TryGetValue("foreign_key_table", out var fkt))
            {
                fromMeta = true;
                targetTable = fkt;
                col.Meta.TryGetValue("foreign_key_column", out targetCol);
            }
            else if (col.ColumnName.EndsWith("_id", StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(col.ColumnName, "id", StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(col.ColumnName, "tenant_id", StringComparison.OrdinalIgnoreCase))
            {
                var entityName = col.ColumnName[..^3];
                targetTable = entityName.EndsWith('s', StringComparison.Ordinal) ? entityName : entityName + "s";
                targetCol = col.ColumnName;
            }

            if (string.IsNullOrWhiteSpace(targetTable) ||
                string.Equals(targetTable, t.Identifier.TableName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var refTable = new TableIdentifier(t.Identifier.Domain, t.Identifier.Schema, targetTable);
            list ??= [];
            list.Add(new TableRelationship(
                FromTable: t.Identifier,
                FromColumn: col.ColumnName,
                ToTable: refTable,
                ToColumn: targetCol ?? col.ColumnName,
                Type: fromMeta ? TableRelationshipType.ForeignKey : TableRelationshipType.SemanticInferred));
        }

        return list;
    }
}
