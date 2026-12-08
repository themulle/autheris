using System;

namespace Autheris.Domain.Common;

/// <summary>
/// Canonical data product address <c>schema.name</c>. One strict parser for every route that addresses a product: exactly one dot, no trimming,
/// no second percent-decode. Callers use <see cref="Format"/> output (never the raw input) for audit and logging.
/// </summary>
public static class ProductId
{
    /// <summary>Maximum length of one part (schema or name).</summary>
    public const int MaxPartLength = 63;

    /// <summary>Maximum accepted length of the raw (routed) identifier.</summary>
    public const int MaxLength = 128;

    /// <summary>The canonical two-part string of a product.</summary>
    public static string Format(string schema, string name) => schema + "." + name;

    /// <summary>
    /// Parses an already-routed identifier. Any <c>%</c>, slash, backslash, <c>?</c>, <c>#</c> or control character is rejected: nothing is decoded.
    /// The name grammar itself stays a service check.
    /// </summary>
    public static bool TryParse(string? raw, out string schema, out string name)
    {
        schema = string.Empty;
        name = string.Empty;
        if (string.IsNullOrEmpty(raw) || raw.Length > MaxLength)
        {
            return false;
        }

        foreach (var c in raw)
        {
            if (c < 0x20 || c == 0x7F || c == '\\' || c == '?' || c == '#' || c == '/' || c == '%')
            {
                return false;
            }
        }

        var span = raw.AsSpan();
        var dot = span.IndexOf('.');
        if (dot < 0 || span[(dot + 1)..].IndexOf('.') >= 0)
        {
            return false;
        }

        var schemaPart = span[..dot];
        var namePart = span[(dot + 1)..];
        if (!IsExactPart(schemaPart) || !IsExactPart(namePart))
        {
            return false;
        }

        schema = schemaPart.ToString();
        name = namePart.ToString();
        return true;
    }

    private static bool IsExactPart(ReadOnlySpan<char> part) =>
        part.Length is > 0 and <= MaxPartLength && !char.IsWhiteSpace(part[0]) && !char.IsWhiteSpace(part[^1]);
}
