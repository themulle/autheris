namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

/// <summary>
/// The CTE definitions visible at one point of a statement, innermost first. A definition sees <see cref="Outer"/>, so a name is always
/// resolved in the scope its body was written in.
/// </summary>
internal sealed class MaskedAggregateCteScope(string key, CommonTableExpression definition, bool isRecursive, MaskedAggregateCteScope? outer)
{
    public string Key { get; } = key;
    public CommonTableExpression Definition { get; } = definition;
    public bool IsRecursive { get; } = isRecursive;
    public MaskedAggregateCteScope? Outer { get; } = outer;

    /// <summary>The definition a one-part name binds to; compared by ordinal bytes like the CTE scope of the security visitor.</summary>
    public static MaskedAggregateCteScope? Find(MaskedAggregateCteScope? scope, SqlQualifiedName name)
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

/// <summary>An output column of a FROM source with its lazily derived type.</summary>
internal sealed class MaskedAggregateColumn(string? name, Func<MaskedAggregateDerivedType> derive)
{
    private MaskedAggregateDerivedType? _type;
    private bool _deriving;

    public string? Name { get; } = name;

    /// <summary>Derived once. A column that would depend on itself has no known type.</summary>
    public MaskedAggregateDerivedType Type
    {
        get
        {
            if (_type is { } known) return known;
            if (_deriving) return MaskedAggregateDerivedType.Unknown;
            _deriving = true;
            try
            {
                _type = derive();
            }
            finally
            {
                _deriving = false;
            }

            return _type.Value;
        }
    }

    public MaskedAggregateColumn Renamed(string newName) => new(newName, () => Type);
}

/// <param name="Name">The alias, or the table name when there is none.</param>
/// <param name="Table">The catalog entry of an unaliased table: only there may a reference carry the schema.</param>
/// <param name="Columns">Null when the output is not known (an unknown table, a width that cannot be determined).</param>
internal sealed record MaskedAggregateSource(string Name, TableCatalogEntry? Table, MaskedAggregateColumn[]? Columns);

/// <summary>The FROM sources of one query block and the block around it.</summary>
internal sealed class MaskedAggregateScope(MaskedAggregateScope? parent)
{
    public MaskedAggregateScope? Parent { get; } = parent;
    public List<MaskedAggregateSource> Sources { get; } = [];

    /// <summary>
    /// The column of this block a reference names, or null when it names none: a listed catalog column or a named output of a source. A
    /// reference to a table as a whole, a struct field, an alias of the select list or an outer column is null here.
    /// </summary>
    public MaskedAggregateColumn? Resolve(ColumnReference reference)
    {
        MaskedAggregateColumn? found = null;
        foreach (var source in Sources)
        {
            if (source.Columns is null || !Matches(source, reference.Name)) continue;
            foreach (var column in source.Columns)
            {
                if (!string.Equals(column.Name, reference.Name.SimpleName, StringComparison.OrdinalIgnoreCase)) continue;
                // The same name twice is a merged USING column or an ambiguity: it has a type only when both agree.
                found = found is null ? column : Merge(found, column);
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

    private static MaskedAggregateColumn Merge(MaskedAggregateColumn a, MaskedAggregateColumn b) =>
        new(a.Name, () => a.Type == b.Type ? a.Type : MaskedAggregateDerivedType.Unknown);

    private static bool Matches(MaskedAggregateSource source, SqlQualifiedName reference)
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
