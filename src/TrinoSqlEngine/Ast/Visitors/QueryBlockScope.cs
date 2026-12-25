namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// The CTE definitions visible at one point of a statement, innermost first. A definition sees <see cref="Outer"/>, so a name is always
/// resolved in the scope its body was written in.
/// </summary>
internal sealed class CteScope(string key, CommonTableExpression definition, bool isRecursive, CteScope? outer)
{
    public string Key { get; } = key;
    public CommonTableExpression Definition { get; } = definition;
    public bool IsRecursive { get; } = isRecursive;
    public CteScope? Outer { get; } = outer;

    /// <summary>The definition a one-part name binds to; compared by ordinal bytes like the CTE scope of the security visitor.</summary>
    public static CteScope? Find(CteScope? scope, SqlQualifiedName name)
    {
        if (!name.IsSimple) return null;
        string wanted = SqlIdentifierHelper.FoldIdentifierForScope(name.Parts[0]);
        for (var current = scope; current is not null; current = current.Outer)
        {
            if (string.Equals(current.Key, wanted, StringComparison.Ordinal)) return current;
        }

        return null;
    }
}

/// <summary>An output column of a FROM source with its lazily derived fact (<typeparamref name="T"/>). The default of the fact means "not known".</summary>
internal sealed class TracedColumn<T>(string? name, Func<T> derive) where T : struct, IEquatable<T>
{
    private T? _fact;
    private bool _deriving;

    public string? Name { get; } = name;

    /// <summary>Derived once. A column that would depend on itself has no known fact.</summary>
    public T Fact
    {
        get
        {
            if (_fact is { } known) return known;
            if (_deriving) return default;
            _deriving = true;
            try
            {
                _fact = derive();
            }
            finally
            {
                _deriving = false;
            }

            return _fact.Value;
        }
    }

    public TracedColumn<T> Renamed(string newName) => new(newName, () => Fact);
}

/// <param name="Name">The alias, or the table name when there is none.</param>
/// <param name="Table">The catalog entry of an unaliased table: only there may a reference carry the schema.</param>
/// <param name="Columns">Null when the output is not known (an unknown table, a width that cannot be determined).</param>
internal sealed record TracedSource<T>(string Name, TableCatalogEntry? Table, TracedColumn<T>[]? Columns) where T : struct, IEquatable<T>;

/// <summary>The FROM sources of one query block and the block around it.</summary>
internal sealed class QueryBlockScope<T>(QueryBlockScope<T>? parent) where T : struct, IEquatable<T>
{
    public QueryBlockScope<T>? Parent { get; } = parent;
    public List<TracedSource<T>> Sources { get; } = [];

    /// <summary>
    /// The column of this block a reference names, or null when it names none: a listed catalog column or a named output of a source. A
    /// reference to a table as a whole, a struct field, an alias of the select list or an outer column is null here.
    /// </summary>
    public TracedColumn<T>? Resolve(ColumnReference reference)
    {
        TracedColumn<T>? found = null;
        foreach (var source in Sources)
        {
            if (source.Columns is null || !Matches(source, reference.Name)) continue;
            foreach (var column in source.Columns)
            {
                if (!string.Equals(column.Name, reference.Name.SimpleName, StringComparison.OrdinalIgnoreCase)) continue;
                // The same name twice is a merged USING column or an ambiguity: it has a fact only when both agree.
                found = found is null ? column : Merge(found, column);
            }
        }

        return found;
    }

    /// <summary>
    /// Like <see cref="Resolve"/>, but only when no other column can be meant: exactly one source has the column, and no source with an unknown
    /// output could have it. <paramref name="isAmbiguous"/> is true when the block may own the name without that being certain.
    /// </summary>
    public TracedColumn<T>? ResolveUnique(ColumnReference reference, out bool isAmbiguous)
    {
        TracedColumn<T>? found = null;
        isAmbiguous = false;
        foreach (var source in Sources)
        {
            if (!Matches(source, reference.Name)) continue;
            if (source.Columns is null)
            {
                isAmbiguous = true;
                return null;
            }

            foreach (var column in source.Columns)
            {
                if (!string.Equals(column.Name, reference.Name.SimpleName, StringComparison.OrdinalIgnoreCase)) continue;
                if (found is not null)
                {
                    isAmbiguous = true;
                    return null;
                }

                found = column;
            }
        }

        return found;
    }

    public bool HasSource(string name)
    {
        foreach (var source in Sources)
        {
            if (string.Equals(source.Name, name, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    private static TracedColumn<T> Merge(TracedColumn<T> a, TracedColumn<T> b) =>
        new(a.Name, () => a.Fact.Equals(b.Fact) ? a.Fact : default);

    private static bool Matches(TracedSource<T> source, SqlQualifiedName reference)
    {
        var parts = reference.Parts;
        if (parts.Count == 1) return true;
        if (!string.Equals(parts[^2].Value, source.Name, StringComparison.OrdinalIgnoreCase)) return false;
        if (parts.Count == 2) return true;
        return source.Table is { Identity: var identity } &&
               string.Equals(parts[^3].Value, identity.Schema, StringComparison.OrdinalIgnoreCase) &&
               (parts.Count == 3 || (parts.Count == 4 && string.Equals(parts[0].Value, identity.Catalog, StringComparison.OrdinalIgnoreCase)));
    }
}
