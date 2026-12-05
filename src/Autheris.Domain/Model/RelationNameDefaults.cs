using System.Security.Cryptography;
using System.Text;

namespace Autheris.Domain.Model;

/// <summary>
/// Issue #1099: the default name of a relation that was declared without a name (a dbt <c>relationships</c> test or
/// foreign-key constraint): the parent model name without a leading <c>stg_</c>. The GraphQL schema recognises it and names
/// the parent-side field after the child table instead, because every unnamed relation of a parent shares that name.
/// </summary>
public static class RelationNameDefaults
{
    private const string StagingPrefix = "stg_";
    private const int DisambiguatedHashLength = 8;

    /// <summary>Maximum length of a persisted relation name (matches the catalog schema column width).</summary>
    public const int MaxDefaultNameLength = 256;

    /// <summary>The default relation name for a relation to <paramref name="parentName"/>.</summary>
    public static string ForParent(string parentName)
    {
        ArgumentNullException.ThrowIfNull(parentName);
        return parentName.Length > StagingPrefix.Length && parentName.StartsWith(StagingPrefix, StringComparison.Ordinal)
            ? parentName[StagingPrefix.Length..]
            : parentName;
    }

    /// <summary>
    /// Derives a deterministic role-playing default relation name from <paramref name="parentName"/> and
    /// <paramref name="childColumns"/> (<c>{parent}_by_{col1}_{col2}</c>), bounded to <see cref="MaxDefaultNameLength"/>.
    /// </summary>
    public static string ForParentAndChildColumns(string parentName, IReadOnlyList<string> childColumns)
    {
        ArgumentNullException.ThrowIfNull(parentName);
        ArgumentNullException.ThrowIfNull(childColumns);
        if (childColumns.Count == 0)
        {
            return ForParent(parentName);
        }

        var parentBase = ForParent(parentName);
        var raw = $"{parentBase}_by_{string.Join('_', childColumns)}";
        if (raw.Length <= MaxDefaultNameLength)
        {
            return raw;
        }

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes(raw), hash);
        var hex = Convert.ToHexStringLower(hash[..(DisambiguatedHashLength / 2)]);
        var prefixLength = MaxDefaultNameLength - DisambiguatedHashLength - 1;
        if (prefixLength > 0 && char.IsHighSurrogate(raw[prefixLength - 1]))
        {
            prefixLength--;
        }

        return string.Concat(raw.AsSpan(0, prefixLength), "_", hex);
    }

    /// <summary>True when <paramref name="relationName"/> is the default name for the parent table <paramref name="parentTableName"/> (case-insensitive).</summary>
    public static bool IsDefaultFor(string? relationName, string? parentTableName)
    {
        if (string.IsNullOrEmpty(relationName) || string.IsNullOrEmpty(parentTableName))
        {
            return false;
        }

        return string.Equals(relationName, parentTableName, StringComparison.OrdinalIgnoreCase)
               || (parentTableName.Length == StagingPrefix.Length + relationName.Length
                   && parentTableName.StartsWith(StagingPrefix, StringComparison.OrdinalIgnoreCase)
                   && parentTableName.EndsWith(relationName, StringComparison.OrdinalIgnoreCase));
    }
}
