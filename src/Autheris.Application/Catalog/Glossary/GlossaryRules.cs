namespace Autheris.Application.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Model;

/// <summary>The bounds and formats of glossary terms and bindings.</summary>
public static class GlossaryRules
{
    public const int MaxConcepts = 10_000;
    public const int MaxLanguages = 20;
    public const int MaxLabelsPerConcept = 50;
    public const int MaxRelated = 50;
    public const int MaxIdLength = 128;
    public const int MaxVersionLength = 64;
    public const int MaxLabelRunes = 128;
    public const int MaxDefinitionRunes = DiscoveryTextSanitizer.MaxDescriptionRunes;

    /// <summary>Most terms bound to one table or column.</summary>
    public const int MaxTermsPerBinding = 20;

    /// <summary>Longest name of a logical table or of a main copy.</summary>
    public const int MaxTableNameLength = 256;

    /// <summary>A term id: letters, digits, <c>_</c>, <c>-</c> and <c>.</c>, starting with a letter or digit. Ids differ by more than letter case.</summary>
    public static bool IsId(string? id) =>
        id is { Length: > 0 and <= MaxIdLength } && char.IsAsciiLetterOrDigit(id[0]) && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.');

    /// <summary>A language code such as <c>de</c> or <c>pt-br</c>.</summary>
    public static bool IsLanguage(string? code) => code is { Length: >= 2 and <= 16 } && code.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') && char.IsAsciiLetter(code[0]);

    public static string? CleanLabel(string? text) => NullIfEmpty(DiscoveryTextSanitizer.SanitizeText(text, MaxLabelRunes));

    public static string? CleanDefinition(string? text) => NullIfEmpty(DiscoveryTextSanitizer.SanitizeText(text, MaxDefinitionRunes, allowNewlinesAndTabs: true));

    /// <summary>The stored form of the term ids of a binding, or null when there are none.</summary>
    public static string? SerializeTerms(IReadOnlyList<string> ids)
    {
        ArgumentNullException.ThrowIfNull(ids);
        return ids.Count == 0 ? null : JsonSerializer.Serialize(ids);
    }

    /// <summary>The term ids of a stored binding. A value that is not a list of ids binds nothing.</summary>
    public static IReadOnlyList<string> ParseTerms(string? stored)
    {
        if (string.IsNullOrEmpty(stored))
        {
            return [];
        }

        try
        {
            return [.. (JsonSerializer.Deserialize<string[]>(stored) ?? []).Where(IsId).Take(MaxTermsPerBinding)];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public static bool TryParseRole(string? text, out GlossaryTableRole role) =>
        Enum.TryParse(text, ignoreCase: true, out role) && Enum.IsDefined(role) && string.Equals(ToWire(role), text, StringComparison.OrdinalIgnoreCase);

    public static bool TryParseStatus(string? text, out GlossaryTermStatus status) =>
        Enum.TryParse(text, ignoreCase: true, out status) && Enum.IsDefined(status) && string.Equals(ToWire(status), text, StringComparison.OrdinalIgnoreCase);

    public static string ToWire(GlossaryTableRole role) => role.ToString().ToLowerInvariant();

    public static string ToWire(GlossaryTermStatus status) => status.ToString().ToLowerInvariant();

    private static string? NullIfEmpty(string? text) => string.IsNullOrEmpty(text) ? null : text;
}
