namespace Autheris.Application.Catalog.Glossary;

using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Model;

/// <summary>The texts glossary terms add to catalog search. Which columns count for a caller is decided by the caller of these methods.</summary>
public static class GlossaryTexts
{
    /// <summary>Every label of a term: preferred, alternative and technical.</summary>
    public static IEnumerable<string> Labels(GlossaryConcept concept) => concept.PrefLabel.Values.Concat(concept.AltLabel).Concat(concept.HiddenLabel);

    /// <summary>The labels of the terms bound to the whole table.</summary>
    public static IEnumerable<string> OfTable(TableMetadata table) => table.Glossary is { TableTerms.Count: > 0 } glossary ? glossary.TableTerms.SelectMany(Labels) : [];

    /// <summary>The labels of the terms bound to a column.</summary>
    public static IEnumerable<string> OfColumn(TableMetadata table, string column) =>
        table.Glossary is { } glossary && glossary.ColumnTerms.TryGetValue(column, out var terms) ? terms.SelectMany(Labels) : [];

    /// <summary>The declared search terms of the table and the labels of its terms.</summary>
    internal static IEnumerable<string> TableSearchTexts(TableMetadata table) =>
        table.Glossary is null ? CatalogSearchTerms.OfTable(table.Table) : CatalogSearchTerms.OfTable(table.Table).Concat(OfTable(table));

    /// <summary>The declared search terms of a column and the labels of its terms.</summary>
    internal static IEnumerable<string> ColumnSearchTexts(TableMetadata table, TableColumn column) =>
        table.Glossary is null ? CatalogSearchTerms.OfColumn(column) : CatalogSearchTerms.OfColumn(column).Concat(OfColumn(table, column.ColumnName));
}
