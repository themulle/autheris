namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Model;

/// <summary>
/// The sync names the type of a column that the governance import registered without one (<see cref="CatalogDefaultColumnType"/>); every other
/// stored type is left alone by it. The mark of such a column is set by that import only, never by a manifest.
/// </summary>
internal static class DbtDefaultColumnType
{
    /// <summary>The type the manifest names for a column without a known one; null leaves the stored type as it is.</summary>
    public static string? Replacement(TableColumn stored, DbtColumnDefinition? declared) =>
        CatalogDefaultColumnType.IsDefault(stored) && !string.IsNullOrWhiteSpace(declared?.DataType) && declared.DataType.Trim().Length <= DbtNewColumns.MaxDataTypeLength
            ? declared.DataType.Trim()
            : null;

    /// <summary>The stored meta for the merge with the manifest: without the mark once the type is known.</summary>
    public static IReadOnlyDictionary<string, string>? MetaOf(TableColumn stored, string? replacement) =>
        replacement is null && CatalogDefaultColumnType.IsDefault(stored) ? stored.Meta : CatalogDefaultColumnType.Without(stored.Meta);

    /// <summary>The meta of a new column: the declared one, with the mark exactly when the type is the default.</summary>
    public static IReadOnlyDictionary<string, string> MetaOfNew(IReadOnlyDictionary<string, string> declared, bool isDefault)
    {
        var meta = new Dictionary<string, string>(CatalogDefaultColumnType.Without(declared)!, StringComparer.OrdinalIgnoreCase);
        if (isDefault)
        {
            meta[CatalogDefaultColumnType.MetaKey] = "true";
        }

        return meta;
    }

    /// <summary>The mark of <paramref name="merged"/> is that of the stored column, whatever the manifest says.</summary>
    public static void Keep(IReadOnlyDictionary<string, string> stored, Dictionary<string, string> merged)
    {
        merged.Remove(CatalogDefaultColumnType.MetaKey);
        if (stored.TryGetValue(CatalogDefaultColumnType.MetaKey, out var mark))
        {
            merged[CatalogDefaultColumnType.MetaKey] = mark;
        }
    }
}
