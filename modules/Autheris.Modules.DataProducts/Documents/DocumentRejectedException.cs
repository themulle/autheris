namespace Autheris.Modules.DataProducts.Documents;

using System;
using System.Collections.Generic;
using Autheris.Application.Common.Yaml;

/// <summary>Why a document was refused. Every refusal rejects the whole document before anything is written.</summary>
public enum DocumentRejection
{
    /// <summary>The text is not acceptable YAML; <see cref="DocumentRejectedException.YamlError"/> names the reason.</summary>
    InvalidYaml,

    /// <summary>The document or a nested value is not a mapping where one is required.</summary>
    NotAMapping,

    /// <summary>A field is not defined by the standard version the document declares.</summary>
    UnknownField,

    /// <summary>A required field is missing or empty.</summary>
    MissingField,

    /// <summary>A value has the wrong type.</summary>
    WrongType,

    /// <summary>A value is outside what is accepted (range, format, length, scheme).</summary>
    InvalidValue,

    /// <summary>The <c>apiVersion</c> is not supported.</summary>
    UnsupportedApiVersion,

    /// <summary>The <c>kind</c> is not the expected one.</summary>
    UnsupportedKind,

    /// <summary>The <c>status</c> is not one of the known values.</summary>
    InvalidStatus,

    /// <summary>A custom property key is neither an Autheris control nor listed as informational.</summary>
    UnknownCustomProperty,

    /// <summary>An Autheris control is used at a level where it has no meaning.</summary>
    MisplacedCustomProperty,

    /// <summary>A custom property key appears twice in one list.</summary>
    DuplicateCustomProperty,

    /// <summary>The value of a custom property does not fit the control it names.</summary>
    InvalidCustomPropertyValue,

    /// <summary>A classification is not in the vocabulary.</summary>
    UnknownClassification,

    /// <summary>The contract describes more tables than allowed.</summary>
    TooManyTables,

    /// <summary>A property names one protection class in <c>classification</c> and another one in its Autheris control.</summary>
    ConflictingClassification,

    /// <summary>The glossary holds more terms than allowed.</summary>
    TooManyTerms,

    /// <summary>Two terms of a glossary have the same id. Letter case does not distinguish ids.</summary>
    DuplicateTerm,

    /// <summary>One label is the preferred label of two terms in the same language.</summary>
    DuplicatePreferredLabel,

    /// <summary>A term is, over its broader terms, broader than itself.</summary>
    BroaderCycle,
}

/// <summary>
/// A document was refused. The message holds the reason code and a path built from field names of the standard and list positions only.
/// It never holds a value or a key taken from the document, so it is safe to log and to return to the caller.
/// </summary>
public sealed class DocumentRejectedException : Exception
{
    public DocumentRejectedException(DocumentRejection code, string path, StrictYamlError? yamlError = null, int line = 0, int column = 0)
        : base(Format(code, path, yamlError, line, column))
    {
        Code = code;
        Path = path;
        YamlError = yamlError;
        Line = line;
        Column = column;
    }

    /// <summary>The reason.</summary>
    public DocumentRejection Code { get; }

    /// <summary>Location in the form <c>$.schema[0].properties[2]</c>. For an unknown field this is the object that holds it.</summary>
    public string Path { get; }

    /// <summary>The YAML level reason when <see cref="Code"/> is <see cref="DocumentRejection.InvalidYaml"/>.</summary>
    public StrictYamlError? YamlError { get; }

    /// <summary>One-based line of the offending node, or 0 when unknown.</summary>
    public int Line { get; }

    /// <summary>One-based column of the offending node, or 0 when unknown.</summary>
    public int Column { get; }

    /// <summary>The closed vocabulary the refused value had to come from; empty when the value has no closed vocabulary.</summary>
    public IReadOnlyList<string> AllowedValues { get; init; } = [];

    private static string Format(DocumentRejection code, string path, StrictYamlError? yamlError, int line, int column)
    {
        var text = yamlError is null ? $"Document rejected: {code} at {path}" : $"Document rejected: {code} ({yamlError}) at {path}";
        return line > 0 ? $"{text}, line {line}, column {column}." : text + ".";
    }
}
