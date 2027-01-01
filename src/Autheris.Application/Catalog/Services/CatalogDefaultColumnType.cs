namespace Autheris.Application.Catalog.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Model;

/// <summary>
/// The mark of a column that an import registered without knowing its type: it is stored as <see cref="TypeName"/> until somebody who knows the
/// type names it. Only that import sets the mark. An uploaded definition states the type itself and therefore removes it.
/// </summary>
public static class CatalogDefaultColumnType
{
    public const string MetaKey = "autheris.default_type";

    public const string TypeName = "string";

    /// <summary>Whether the type of <paramref name="column"/> is still the default; a type somebody has set since is none, whatever the mark says.</summary>
    public static bool IsDefault(TableColumn column)
    {
        ArgumentNullException.ThrowIfNull(column);
        return string.Equals(column.DataType, TypeName, StringComparison.OrdinalIgnoreCase) && column.Meta?.ContainsKey(MetaKey) == true;
    }

    /// <summary><paramref name="meta"/> without the mark, in any spelling; the same instance when it has none.</summary>
    public static IReadOnlyDictionary<string, string>? Without(IReadOnlyDictionary<string, string>? meta) =>
        meta is null || !meta.Keys.Any(IsMark)
            ? meta
            : meta.Where(static m => !IsMark(m.Key)).ToDictionary(static m => m.Key, static m => m.Value, StringComparer.OrdinalIgnoreCase);

    private static bool IsMark(string key) => string.Equals(key, MetaKey, StringComparison.OrdinalIgnoreCase);
}
