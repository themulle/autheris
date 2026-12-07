using System;

namespace Autheris.Domain.Common;

/// <summary>
/// Canonical dataset address <c>domain.schema.table</c> (the <see cref="TableIdentifier.ToString"/> form).
/// One strict parser for every route that addresses a dataset: no trimming, no second percent-decode, no slash sugar.
/// Callers use <see cref="Format"/> output (never the raw input) for lookups, audit and logging.
/// </summary>
public static class DatasetId
{
    /// <summary>Maximum accepted length of the raw (routed) identifier.</summary>
    public const int MaxLength = 512;

    /// <summary>The canonical three-part string of the identifier.</summary>
    public static string Format(TableIdentifier id) => id.ToString();

    /// <summary>
    /// Parses an already-routed identifier. Any <c>%</c> (including an encoded slash), literal slash, control character, backslash, <c>?</c> or <c>#</c>
    /// is rejected: nothing is decoded. Two parts mean <c>default.schema.table</c>.
    /// </summary>
    public static bool TryParse(string? raw, out TableIdentifier id)
    {
        id = default;
        if (string.IsNullOrEmpty(raw) || raw.Length > MaxLength)
        {
            return false;
        }

        foreach (var c in raw)
        {
            if (c < 0x20 || c == 0x7F || c == '\\' || c == '?' || c == '#' || c == '/')
            {
                return false;
            }
        }

        // Any '%' (including an encoded slash) is rejected; nothing is decoded.
        if (raw.Contains('%', StringComparison.Ordinal))
        {
            return false;
        }

        var span = raw.AsSpan();
        var first = span.IndexOf('.');
        if (first < 0)
        {
            return false;
        }

        var restAfterFirst = span[(first + 1)..];
        var second = restAfterFirst.IndexOf('.');
        string domain;
        string schema;
        string table;
        if (second < 0)
        {
            domain = "default";
            schema = span[..first].ToString();
            table = restAfterFirst.ToString();
        }
        else
        {
            var tail = restAfterFirst[(second + 1)..];
            if (tail.IndexOf('.') >= 0)
            {
                return false;
            }

            domain = span[..first].ToString();
            schema = restAfterFirst[..second].ToString();
            table = tail.ToString();
        }

        if (!IsExactPart(domain) || !IsExactPart(schema) || !IsExactPart(table))
        {
            return false;
        }

        return TableIdentifier.TryCreate(domain, schema, table, out id);
    }

    private static bool IsExactPart(string part) =>
        part.Length > 0 && !char.IsWhiteSpace(part[0]) && !char.IsWhiteSpace(part[^1]);
}
