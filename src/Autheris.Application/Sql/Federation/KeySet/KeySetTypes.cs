namespace Autheris.Application.Sql.Federation.KeySet;

using System;
using System.Collections.Generic;

/// <summary>
/// Which join columns may be compared at the source instead of in the engine. The source must return at least every row whose key equals a
/// staged key. That holds within numbers, within variable-length text and for equal type names; it does not hold where the source converts
/// or pads (text against numbers, fixed-length text, times against dates), so such a join is not reduced.
/// </summary>
internal static class KeySetTypes
{
    private static readonly HashSet<string> Numbers = new(StringComparer.Ordinal)
    {
        "tinyint", "smallint", "integer", "int", "bigint", "int2", "int4", "int8", "long", "decimal", "numeric", "number"
    };

    private static readonly HashSet<string> Texts = new(StringComparer.Ordinal)
    {
        "varchar", "nvarchar", "varchar2", "nvarchar2", "text", "ntext", "string", "character varying"
    };

    private static readonly HashSet<string> FixedLengthTexts = new(StringComparer.Ordinal) { "char", "nchar", "character", "bpchar" };

    /// <summary>A type that the catalog does not know keeps the previous behavior: the join is reduced.</summary>
    public static bool AreComparable(string? left, string? right)
    {
        var (l, r) = (BaseName(left), BaseName(right));
        if (l.Length == 0 || r.Length == 0)
        {
            return true;
        }

        return !FixedLengthTexts.Contains(l) && !FixedLengthTexts.Contains(r) &&
               (l == r || (Numbers.Contains(l) && Numbers.Contains(r)) || (Texts.Contains(l) && Texts.Contains(r)));
    }

    private static string BaseName(string? type)
    {
        var name = (type ?? string.Empty).Trim().ToLowerInvariant();
        var arguments = name.IndexOf('(', StringComparison.Ordinal);
        return arguments < 0 ? name : (name[..arguments] + name[(name.IndexOf(')', StringComparison.Ordinal) + 1)..]).Trim();
    }
}
