namespace Autheris.Application.Common.Yaml;

using System;
using System.Globalization;

/// <summary>Why <see cref="StrictYamlReader"/> refused a document.</summary>
public enum StrictYamlError
{
    /// <summary>The document is empty or has no content node.</summary>
    Empty,

    /// <summary>The document is larger than the byte limit.</summary>
    DocumentTooLarge,

    /// <summary>The bytes are not valid UTF-8.</summary>
    InvalidEncoding,

    /// <summary>The text contains a control character or an unpaired surrogate.</summary>
    InvalidCharacter,

    /// <summary>The text is not well-formed YAML.</summary>
    Syntax,

    /// <summary>An anchor is defined.</summary>
    Anchor,

    /// <summary>An alias is used.</summary>
    Alias,

    /// <summary>A tag is set.</summary>
    Tag,

    /// <summary>A directive (<c>%YAML</c>, <c>%TAG</c>) is present.</summary>
    Directive,

    /// <summary>The stream holds more than one document.</summary>
    MultipleDocuments,

    /// <summary>A mapping repeats a key.</summary>
    DuplicateKey,

    /// <summary>A mapping uses the merge key <c>&lt;&lt;</c>.</summary>
    MergeKey,

    /// <summary>A mapping key is not a scalar.</summary>
    ComplexKey,

    /// <summary>The nesting is deeper than the limit.</summary>
    DepthExceeded,

    /// <summary>The document has more mappings and sequences than the limit.</summary>
    TooManyObjects,

    /// <summary>A mapping or sequence has more entries than the limit.</summary>
    TooManyProperties,

    /// <summary>The document has more parser events than the limit.</summary>
    TooManyEvents,

    /// <summary>A scalar is longer than the limit.</summary>
    ScalarTooLong,
}

/// <summary>
/// A document was refused. The message holds the reason code and the position only, never any part of the document, so it is safe to log
/// and to return to a caller.
/// </summary>
public sealed class StrictYamlException : Exception
{
    public StrictYamlException(StrictYamlError error, int line = 0, int column = 0)
        : base(Format(error, line, column))
    {
        Error = error;
        Line = line;
        Column = column;
    }

    /// <summary>The reason.</summary>
    public StrictYamlError Error { get; }

    /// <summary>One-based line of the offending node, or 0 when unknown.</summary>
    public int Line { get; }

    /// <summary>One-based column of the offending node, or 0 when unknown.</summary>
    public int Column { get; }

    private static string Format(StrictYamlError error, int line, int column) =>
        line > 0
            ? string.Create(CultureInfo.InvariantCulture, $"YAML document refused: {error} at line {line}, column {column}.")
            : $"YAML document refused: {error}.";
}
