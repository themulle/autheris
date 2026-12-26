namespace Autheris.Application.Sql.Federation.Conjuncts;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The SQL scope rules for table names in a statement over several sources: a reference with an alias is known by its alias only, one
/// without an alias by the last part of its name. Every step that attributes a column to a table uses these rules, so that an alias which
/// equals the name of another table never selects that table.
/// </summary>
internal static class TableReferenceNames
{
    /// <summary>The name that a one-part qualifier must carry to select the reference.</summary>
    public static string Exposed(TableAccessTarget target) => string.IsNullOrWhiteSpace(target.Alias) ? target.TableName : target.Alias;

    /// <summary>The name a FROM entry exposes to its scope; null for a join.</summary>
    public static string? Exposed(TableSource source) => source switch
    {
        NamedTableSource named => named.Alias?.Value ?? named.Name.Parts[^1].Value,
        SubqueryTableSource subquery => subquery.Alias.Value,
        LateralTableSource lateral => lateral.Alias.Value,
        _ => null
    };

    /// <summary>True when the statement node <paramref name="source"/> is the reference <paramref name="target"/>: same name as written, same alias.</summary>
    public static bool IsSameReference(NamedTableSource source, TableAccessTarget target)
    {
        var parts = source.Name.Parts;
        return Same(parts[^1].Value, target.TableName) &&
               Same(parts.Count >= 2 ? parts[^2].Value : null, target.Schema) &&
               Same(parts.Count >= 3 ? parts[^3].Value : null, target.Catalog) &&
               Same(source.Alias?.Value, target.Alias);
    }

    /// <summary>
    /// True when the written qualifier selects the reference: one part is its exposed name; two or more parts are the end of its name as
    /// written or of its full catalog name.
    /// </summary>
    public static bool Selects(IReadOnlyList<string> qualifier, TableAccessTarget target, TableIdentifier identifier) => qualifier.Count switch
    {
        0 => false,
        1 => Same(qualifier[0], Exposed(target)),
        _ => EndsWith([target.Catalog, target.Schema, target.TableName], qualifier) ||
             EndsWith([identifier.Domain, identifier.Schema, identifier.TableName], qualifier)
    };

    public static bool Selects(IReadOnlyList<string> qualifier, ResolvedSourceTable table) => Selects(qualifier, table.Target, table.ResolvedIdentifier);

    /// <summary>
    /// The rule of the checks that refuse a column and of the staged columns: true for every qualifier that <see cref="Selects(IReadOnlyList{string}, TableAccessTarget, TableIdentifier)"/>
    /// accepts (one, two or three parts) and also for the bare name of a table with an alias. It may name one table too many, never one too few.
    /// </summary>
    public static bool MayName(string qualifier, TableAccessTarget target, TableIdentifier identifier) =>
        (!string.IsNullOrEmpty(target.Alias) && Same(qualifier, target.Alias)) ||
        IsEndOf(qualifier, target.FullName) ||
        IsEndOf(qualifier, $"{identifier.Domain}.{identifier.Schema}.{identifier.TableName}");

    /// <summary>The qualifier parts of a column reference.</summary>
    public static IReadOnlyList<string> QualifierOf(ColumnReference column) =>
        column.Name.Parts.Take(column.Name.Parts.Count - 1).Select(static p => p.Value).ToList();

    /// <summary>The entries of a FROM clause in order; a join contributes the entries of both sides.</summary>
    public static IEnumerable<TableSource> Entries(TableSource? from)
    {
        var stack = new Stack<TableSource>();
        if (from is not null)
        {
            stack.Push(from);
        }

        while (stack.Count > 0)
        {
            var source = stack.Pop();
            if (source is JoinedTableSource join)
            {
                stack.Push(join.Right);
                stack.Push(join.Left);
            }
            else
            {
                yield return source;
            }
        }
    }

    private static bool EndsWith(IReadOnlyList<string?> name, IReadOnlyList<string> qualifier)
    {
        if (qualifier.Count > name.Count)
        {
            return false;
        }

        for (int i = 1; i <= qualifier.Count; i++)
        {
            if (string.IsNullOrEmpty(name[^i]) || !Same(name[^i], qualifier[^i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsEndOf(string qualifier, string name) => Same(qualifier, name) || name.EndsWith("." + qualifier, StringComparison.OrdinalIgnoreCase);

    private static bool Same(string? left, string? right) =>
        string.Equals(left ?? string.Empty, right ?? string.Empty, StringComparison.OrdinalIgnoreCase);
}
