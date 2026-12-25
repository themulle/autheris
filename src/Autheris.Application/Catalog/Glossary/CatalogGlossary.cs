namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// The terms of all glossaries at one generation. It resolves the approved bindings of catalog tables and attaches them in memory
/// (<see cref="TableMetadata.Glossary"/>). A term that is deprecated or not in a glossary counts nowhere; its binding stays stored.
/// </summary>
public sealed class CatalogGlossary
{
    public static readonly CatalogGlossary Empty = new(0, []);

    private readonly HashSet<string> _known;
    private readonly Dictionary<string, GlossaryConcept> _counting;

    public CatalogGlossary(long generation, IEnumerable<GlossaryConcept> concepts)
    {
        ArgumentNullException.ThrowIfNull(concepts);
        var all = concepts as IReadOnlyCollection<GlossaryConcept> ?? [.. concepts];
        Generation = generation;
        _known = all.Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        _counting = all.Where(c => c.Status != GlossaryTermStatus.Deprecated)
            .DistinctBy(c => c.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
    }

    public long Generation { get; }

    /// <summary>True when a glossary holds the term, whatever its status.</summary>
    public bool Knows(string id) => _known.Contains(id);

    /// <summary>The tables with their bindings attached; the list itself when no table changes.</summary>
    public IReadOnlyList<TableMetadata> Attach(IReadOnlyList<TableMetadata> tables)
    {
        ArgumentNullException.ThrowIfNull(tables);
        TableMetadata[]? copy = null;
        for (var i = 0; i < tables.Count; i++)
        {
            var glossary = Resolve(tables[i]);
            if (glossary is not null || tables[i].Glossary is not null)
            {
                copy ??= [.. tables];
                copy[i] = tables[i] with { Glossary = glossary };
            }
        }

        return copy ?? tables;
    }

    private TableGlossary? Resolve(TableMetadata table)
    {
        var meta = table.Table.SourceMeta;
        var tableTerms = Terms(ReviewedCatalogTexts.ApprovedBinding(meta, ReviewedText.Terms));
        Dictionary<string, IReadOnlyList<GlossaryConcept>>? columnTerms = null;
        foreach (var column in table.Columns)
        {
            var terms = Terms(ReviewedCatalogTexts.ApprovedBinding(column.Meta, ReviewedText.Terms));
            if (terms.Count > 0)
            {
                (columnTerms ??= new(StringComparer.OrdinalIgnoreCase))[column.ColumnName] = terms;
            }
        }

        var logical = ReviewedCatalogTexts.ApprovedBinding(meta, ReviewedText.LogicalTable);
        var main = ReviewedCatalogTexts.ApprovedBinding(meta, ReviewedText.MainTable);
        GlossaryTableRole? role = GlossaryRules.TryParseRole(ReviewedCatalogTexts.ApprovedBinding(meta, ReviewedText.TableRole), out var parsed) ? parsed : null;
        if (tableTerms.Count == 0 && columnTerms is null && logical is null && main is null && role is null)
        {
            return null;
        }

        var result = new TableGlossary { Generation = Generation, TableTerms = tableTerms, LogicalTable = logical, Role = role, GroupKey = GroupKey(table, logical, main, role) };
        return columnTerms is null ? result : result with { ColumnTerms = columnTerms };
    }

    // Copies share the logical table, or else the name of the main copy, which the main copy itself carries as its own name. Never across data sources.
    private static string? GroupKey(TableMetadata table, string? logical, string? main, GlossaryTableRole? role)
    {
        var id = table.Identifier;
        var name = logical is not null ? "logical\n" + logical
            : main is not null ? "main\n" + (main.Contains('.', StringComparison.Ordinal) ? main : $"{id.Schema}.{main}")
            : role == GlossaryTableRole.Main ? $"main\n{id.Schema}.{id.TableName}"
            : null;
        return name is null ? null : $"{id.Domain}\n{name}".ToUpperInvariant();
    }

    private IReadOnlyList<GlossaryConcept> Terms(string? stored)
    {
        if (stored is null)
        {
            return [];
        }

        var result = new List<GlossaryConcept>();
        foreach (var id in GlossaryRules.ParseTerms(stored))
        {
            if (_counting.TryGetValue(id, out var concept))
            {
                result.Add(concept);
            }
        }

        return result;
    }
}
