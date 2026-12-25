namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;

/// <summary>How far a glossary term is agreed. A deprecated term is kept in the glossary and counts nowhere.</summary>
public enum GlossaryTermStatus
{
    Proposed,
    Confirmed,
    Deprecated
}

/// <summary>What a table is among the copies of one logical table.</summary>
public enum GlossaryTableRole
{
    /// <summary>The copy to prefer.</summary>
    Main,

    /// <summary>The same table for another unit, for example another company.</summary>
    Variant,

    /// <summary>A plain copy.</summary>
    Copy,

    /// <summary>A backup, staging or temporary table.</summary>
    Technical,

    /// <summary>A table that has no copies.</summary>
    Standard
}

/// <summary>
/// One term of a glossary, with the names of SKOS. Labels and definitions are untrusted text; they are sanitized and bounded when a glossary is read.
/// Labels and definitions with a language are keyed by the lower-case language code.
/// </summary>
public sealed record GlossaryConcept(string Id, GlossaryTermStatus Status, IReadOnlyDictionary<string, string> PrefLabel)
{
    public string? Domain { get; init; }

    public IReadOnlyList<string> AltLabel { get; init; } = [];

    /// <summary>Technical names: searchable, never shown.</summary>
    public IReadOnlyList<string> HiddenLabel { get; init; } = [];

    public IReadOnlyDictionary<string, string> Definition { get; init; } = new Dictionary<string, string>();

    /// <summary>The id of the broader term, or null.</summary>
    public string? Broader { get; init; }

    public IReadOnlyList<string> Related { get; init; } = [];
}

/// <summary>A glossary document. It replaces the stored glossary with the same id as a whole.</summary>
public sealed record GlossaryDocument(string Id, string Version, IReadOnlyList<GlossaryConcept> Concepts);

/// <summary>The approved glossary bindings of one table, resolved against the glossary. Only terms that count are listed.</summary>
public sealed record TableGlossary
{
    /// <summary>The generation of the glossary the terms were resolved with.</summary>
    public long Generation { get; init; }

    /// <summary>The terms the whole table stands for.</summary>
    public IReadOnlyList<GlossaryConcept> TableTerms { get; init; } = [];

    /// <summary>The terms per column name.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<GlossaryConcept>> ColumnTerms { get; init; } =
        new Dictionary<string, IReadOnlyList<GlossaryConcept>>(StringComparer.OrdinalIgnoreCase);

    public string? LogicalTable { get; init; }

    public GlossaryTableRole? Role { get; init; }

    /// <summary>The key the copies of one logical table share, or null. Never shown.</summary>
    public string? GroupKey { get; init; }
}

/// <summary>A term as one caller sees it on one table: <see cref="Columns"/> holds only columns whose texts the caller may read.</summary>
public sealed record DiscoveryTerm(string Id, string Label, string Status, string? Definition, bool WholeTable, IReadOnlyList<string> Columns)
{
    /// <summary>The term itself, for matching and for another language. Its technical names are never shown.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public GlossaryConcept? Concept { get; init; }
}

/// <summary>Another copy of the same logical table that the caller may discover.</summary>
public sealed record TableVariant(string Dataset, string? DisplayName, string? Role);

/// <summary>The glossary view of one table for one caller.</summary>
public sealed record DiscoveryGlossary
{
    public IReadOnlyList<DiscoveryTerm> Terms { get; init; } = [];

    /// <summary>What one row stands for.</summary>
    public string? Granularity { get; init; }

    public string? LogicalTable { get; init; }

    public string? TableRole { get; init; }

    public IReadOnlyList<TableVariant> Variants { get; init; } = [];
}

/// <summary>
/// Why a search hit was found: a term one of whose labels matches the query. <paramref name="MatchedLabel"/> is null when only a technical name matched.
/// </summary>
public sealed record MatchedConcept(string Id, string Label, string Status, string? MatchedLabel, IReadOnlyList<string> Columns);
