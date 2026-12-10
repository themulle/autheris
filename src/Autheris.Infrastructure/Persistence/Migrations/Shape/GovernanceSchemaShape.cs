namespace Autheris.Infrastructure.Persistence.Migrations.Shape;

/// <summary>
/// A column of the expected or the actual governance schema. <see cref="Family"/> is the engine-neutral type family.
/// <see cref="Nullable"/> is normalised (I388-SC-11): primary key columns are never nullable, whatever the catalog reports.
/// </summary>
internal sealed record SchemaColumn(string Name, string Type, string Family, bool Nullable = false);

/// <summary>
/// An explicitly named index (auto-named constraint indexes are not part of the shape). <see cref="Filter"/> is the predicate of a
/// PostgreSQL partial or SQL Server filtered index as the catalog renders it (null for a full index); it is compared normalised
/// (<see cref="SchemaDefinitionText"/>).
/// </summary>
internal sealed record SchemaIndex(string Name, bool Unique, IReadOnlyList<string> Columns, string? Filter = null);

/// <summary>
/// A foreign key, identified by its structure (SQL Server generates random names for unnamed constraints): the ordered referencing
/// columns, the referenced table and columns, and the delete action (<c>NO_ACTION</c>, <c>RESTRICT</c>, <c>CASCADE</c>, <c>SET_NULL</c>,
/// <c>SET_DEFAULT</c>).
/// </summary>
internal sealed record SchemaForeignKey(IReadOnlyList<string> Columns, string ReferencedTable, IReadOnlyList<string> ReferencedColumns, string OnDelete);

/// <summary>
/// A CHECK constraint. <see cref="Name"/> is null when the engine generated the name (SQL Server unnamed constraints); the check is
/// then identified by its normalised <see cref="Definition"/>.
/// </summary>
internal sealed record SchemaCheck(string? Name, string Definition);

/// <summary>A table with its columns (catalog order), ordered primary key columns, named indexes, foreign keys and CHECK constraints.</summary>
internal sealed record SchemaTable(
    string Name,
    IReadOnlyList<SchemaColumn> Columns,
    IReadOnlyList<string> PrimaryKey,
    IReadOnlyList<SchemaIndex> Indexes,
    IReadOnlyList<SchemaForeignKey>? ForeignKeys = null,
    IReadOnlyList<SchemaCheck>? Checks = null);

/// <summary>The shape of a governance schema, either the embedded snapshot of the baseline or the one read from a database.</summary>
internal sealed record GovernanceSchemaShape(string Engine, IReadOnlyList<SchemaTable> Tables);

/// <summary>Type families that make column types comparable without depending on length, nullability or defaults (plan D-3).</summary>
internal static class SchemaTypeFamily
{
    public const string String = "string";
    public const string Integer = "integer";
    public const string Decimal = "decimal";
    public const string Float = "float";
    public const string Boolean = "boolean";
    public const string DateTime = "datetime";
    public const string Binary = "binary";
    public const string Json = "json";
    public const string Other = "other";
}

public enum SchemaDeviationKind
{
    MissingTable,
    MissingColumn,
    WrongType,
    WrongPrimaryKey,
    MissingIndex,
    WrongIndex,
    WrongNullability,
    MissingForeignKey,
    MissingCheck,
    WrongCheck
}

/// <summary>One difference between the expected and the actual governance schema. Carries identifiers only, never data.</summary>
public sealed record SchemaDeviation(SchemaDeviationKind Kind, string Table, string? Name, string Expected, string? Found);

/// <summary>
/// Normalisation of catalog-rendered SQL fragments (CHECK definitions, index predicates) for comparison: case, whitespace, quoting,
/// brackets, parentheses and PostgreSQL type casts (<c>::text</c>, <c>::character varying</c>, <c>::text[]</c>) are not significant,
/// so a different rendering of the same expression by another engine version does not count as drift.
/// </summary>
internal static partial class SchemaDefinitionText
{
    public static string Normalize(string? definition)
    {
        if (string.IsNullOrWhiteSpace(definition))
        {
            return string.Empty;
        }

        var text = Casts().Replace(definition.ToLowerInvariant(), string.Empty);
        var sb = new System.Text.StringBuilder(text.Length);
        foreach (var c in text)
        {
            if (!char.IsWhiteSpace(c) && c is not ('(' or ')' or '[' or ']' or '"'))
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Marks a predicate or definition that exists but that the login may not read (SQL Server returns NULL for <c>filter_definition</c>
    /// and <c>definition</c> without VIEW DEFINITION). It matches any expected definition: the object and its kind are still verified.
    /// </summary>
    public const string Unreadable = "(definition not visible to this login)";

    public static bool Same(string? a, string? b) =>
        string.Equals(a, Unreadable, StringComparison.Ordinal) || string.Equals(b, Unreadable, StringComparison.Ordinal)
            ? a is not null && b is not null
            : string.Equals(Normalize(a), Normalize(b), StringComparison.Ordinal);

    [System.Text.RegularExpressions.GeneratedRegex(@"::\s*(?:""?[a-z_][a-z0-9_]*""?)(?:\s+(?:varying|precision|with(?:out)?\s+time\s+zone))*(?:\s*\[\])?", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex Casts();
}
