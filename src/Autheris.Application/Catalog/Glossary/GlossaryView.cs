namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// What one caller sees of the glossary on a table. Everything is read from the caller's projection: a term counts through a column only when the caller
/// may read the texts of that column, and copies are only the ones the caller may discover.
/// </summary>
internal static class GlossaryView
{
    /// <summary>The most terms a search hit names.</summary>
    public const int MaxMatchedConcepts = 5;

    /// <summary>The most columns named for one matched term.</summary>
    public const int MaxMatchedColumns = 10;

    /// <summary>The projected object with its terms and granularity. The logical table, the role and the copies are added by <see cref="WithCopies"/>.</summary>
    public static DiscoveryObject Apply(DiscoveryObject projected, TableMetadata table, string? language)
    {
        var granularity = DiscoveryTextSanitizer.SanitizeText(ReviewedCatalogTexts.GranularityOf(table.Table), DiscoveryTextSanitizer.MaxDescriptionRunes);
        if (table.Glossary is null && string.IsNullOrEmpty(granularity))
        {
            return projected;
        }

        var terms = new Dictionary<string, (GlossaryConcept Concept, bool WholeTable, List<string> Columns)>(StringComparer.OrdinalIgnoreCase);
        if (table.Glossary is { } glossary)
        {
            foreach (var concept in glossary.TableTerms)
            {
                terms.TryAdd(concept.Id, (concept, true, []));
            }

            foreach (var column in DiscoveryColumnVisibility.VisibleColumns(projected).Where(c => !projected.HiddenTextColumns.Contains(c.Name)))
            {
                foreach (var concept in glossary.ColumnTerms.GetValueOrDefault(column.Name) ?? [])
                {
                    terms.TryAdd(concept.Id, (concept, false, []));
                    terms[concept.Id].Columns.Add(column.Name);
                }
            }
        }

        // Nothing to show means no glossary at all: an empty one would tell that something is bound.
        return terms.Count == 0 && string.IsNullOrEmpty(granularity) ? projected : projected with
        {
            Glossary = new DiscoveryGlossary
            {
                Granularity = string.IsNullOrEmpty(granularity) ? null : granularity,
                Terms = [.. terms.Values.Select(t => Localize(new DiscoveryTerm(t.Concept.Id, string.Empty, GlossaryRules.ToWire(t.Concept.Status), null, t.WholeTable, t.Columns) { Concept = t.Concept }, language))],
            },
        };
    }

    /// <summary>
    /// The object with its logical table, role and <paramref name="copies"/> (the other copies the caller may discover). A role or a logical name that
    /// only says that there is a main copy is left out when the caller cannot see one.
    /// </summary>
    public static DiscoveryObject WithCopies(DiscoveryObject projected, TableMetadata table, IReadOnlyCollection<TableMetadata> copies)
    {
        if (table.Glossary is not { } glossary)
        {
            return projected;
        }

        var mainVisible = glossary.Role == GlossaryTableRole.Main || copies.Any(c => c.Glossary?.Role == GlossaryTableRole.Main);
        string? RoleOf(GlossaryTableRole? role) => role is null || (role is GlossaryTableRole.Variant or GlossaryTableRole.Copy && !mainVisible) ? null : GlossaryRules.ToWire(role.Value);
        var logical = copies.Count > 0 || glossary.Role is GlossaryTableRole.Main or GlossaryTableRole.Standard
            ? DiscoveryTextSanitizer.SanitizeText(glossary.LogicalTable, GlossaryRules.MaxTableNameLength)
            : null;
        var role = RoleOf(glossary.Role);
        return logical is null && role is null && copies.Count == 0 ? projected : projected with
        {
            Glossary = (projected.Glossary ?? new DiscoveryGlossary()) with
            {
                LogicalTable = logical,
                TableRole = role,
                Variants =
                [
                    .. copies.Select(c => new TableVariant(
                        CatalogObjectNames.ShortName(c.Identifier).ToLowerInvariant(),
                        DiscoveryTextSanitizer.SanitizeText(c.Table.DisplayName, DiscoveryTextSanitizer.MaxDisplayNameRunes),
                        RoleOf(c.Glossary?.Role))),
                ],
            },
        };
    }

    /// <summary>The hit with the terms the query matches and the glossary facts of its table.</summary>
    public static CatalogSearchHit ToHit(CatalogSearchHit hit, DiscoveryGlossary? glossary, string? query) => glossary is null
        ? hit
        : hit with
        {
            MatchedConcepts = Match(glossary.Terms, query),
            Granularity = glossary.Granularity,
            LogicalTable = glossary.LogicalTable,
            TableRole = glossary.TableRole,
            Variants = glossary.LogicalTable is null && glossary.Variants.Count == 0 ? null : glossary.Variants,
        };

    /// <summary>The term with its label and definition in <paramref name="language"/>, or else in the first language of the glossary.</summary>
    public static DiscoveryTerm Localize(DiscoveryTerm term, string? language) => term.Concept is not { } concept
        ? term
        : term with { Label = Text(concept.PrefLabel, language) ?? concept.Id, Definition = Text(concept.Definition, language) };

    // The terms that match the most words of the query. Several terms with the same number are all named, so that an agent can ask which one is meant.
    private static List<MatchedConcept>? Match(IReadOnlyList<DiscoveryTerm> terms, string? query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return null;
        }

        var best = 0;
        var matched = new List<MatchedConcept>();
        foreach (var term in terms)
        {
            if (term.Concept is not { } concept)
            {
                continue;
            }

            var (count, label) = (0, (string?)null);
            foreach (var candidate in concept.PrefLabel.Values.Concat(concept.AltLabel))
            {
                if (DiscoveryVisibleTextMatcher.LabelMatchCount(candidate, query) is var found && found > count)
                {
                    (count, label) = (found, candidate);
                }
            }

            foreach (var candidate in concept.HiddenLabel)
            {
                if (DiscoveryVisibleTextMatcher.LabelMatchCount(candidate, query) is var found && found > count)
                {
                    (count, label) = (found, null);
                }
            }

            if (count == 0 || count < best)
            {
                continue;
            }

            if (count > best)
            {
                best = count;
                matched.Clear();
            }

            if (matched.Count < MaxMatchedConcepts)
            {
                matched.Add(new MatchedConcept(term.Id, term.Label, term.Status, label, [.. term.Columns.Take(MaxMatchedColumns)]));
            }
        }

        return matched.Count == 0 ? null : matched;
    }

    private static string? Text(IReadOnlyDictionary<string, string> texts, string? language)
    {
        if (!string.IsNullOrWhiteSpace(language))
        {
            var code = language.Trim().ToLowerInvariant();
            if (texts.TryGetValue(code, out var exact) || (code.IndexOf('-', StringComparison.Ordinal) is > 0 and var dash && texts.TryGetValue(code[..dash], out exact)))
            {
                return exact;
            }
        }

        return texts.Values.FirstOrDefault();
    }
}
