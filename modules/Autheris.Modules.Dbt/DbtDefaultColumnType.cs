namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// The type of a column that the governance import registered without knowing it. The column says so in its meta until a manifest sync names
/// the type; every other stored type is left alone by the sync.
/// </summary>
internal static class DbtDefaultColumnType
{
    private const string Key = "autheris_default_type";

    public static IReadOnlyDictionary<string, string> Meta { get; } = new Dictionary<string, string> { [Key] = "true" };

    public static bool IsDefault(TableColumn column) => column.Meta?.ContainsKey(Key) == true;

    /// <summary>The type the manifest names for a column without a known one; null leaves the stored type as it is.</summary>
    public static string? Replacement(TableColumn stored, DbtColumnDefinition? declared) =>
        IsDefault(stored) && !string.IsNullOrWhiteSpace(declared?.DataType) && declared.DataType.Trim().Length <= DbtNewColumns.MaxDataTypeLength ? declared.DataType.Trim() : null;

    /// <summary>The stored meta for the merge with the manifest: without the mark once the type is known.</summary>
    public static IReadOnlyDictionary<string, string>? MetaOf(TableColumn stored, string? replacement) => replacement is null
        ? stored.Meta
        : stored.Meta!.Where(static m => !string.Equals(m.Key, Key, StringComparison.OrdinalIgnoreCase)).ToDictionary(static m => m.Key, static m => m.Value, StringComparer.OrdinalIgnoreCase);

    /// <summary>Keeps the mark in <paramref name="merged"/>, which takes other keys from the manifest only.</summary>
    public static void Keep(IReadOnlyDictionary<string, string> stored, Dictionary<string, string> merged)
    {
        if (stored.TryGetValue(Key, out var mark))
        {
            merged[Key] = mark;
        }
    }
}
