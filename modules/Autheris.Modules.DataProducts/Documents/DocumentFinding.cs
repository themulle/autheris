namespace Autheris.Modules.DataProducts.Documents;

/// <summary>What a reader noticed in an accepted document without acting on it.</summary>
public enum DocumentFindingCode
{
    /// <summary><c>team</c> was present and is ignored; owners come from the directory only.</summary>
    IgnoredTeam,

    /// <summary><c>roles</c> were present and are ignored; no grant is ever created from a document.</summary>
    IgnoredRoles,

    /// <summary>A transformation detail was present and is dropped; it can name base objects.</summary>
    IgnoredTransformDetails,

    /// <summary><c>examples</c> were present and are dropped; they can hold real values.</summary>
    IgnoredExamples,

    /// <summary>Enumeration values were present and are dropped; they can hold real values.</summary>
    IgnoredEnumValues,

    /// <summary>A field the standard marks as deprecated was present and is ignored.</summary>
    IgnoredDeprecatedField,

    /// <summary>Software bill of materials or management port details were present and are ignored.</summary>
    IgnoredPortDetails,

    /// <summary>Links to authoritative definitions were present and valid; the catalog has no place for them, so they are not stored.</summary>
    LinkNotStored,

    /// <summary>A term id is not in the glossary. The reference is kept, because glossary and contracts are released independently.</summary>
    UnknownTerm,
}

/// <summary>A finding with the path where it was noticed. Paths are built the same way as in <see cref="DocumentRejectedException"/>.</summary>
public sealed record DocumentFinding(DocumentFindingCode Code, string Path);
