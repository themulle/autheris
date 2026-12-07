namespace TrinoSqlEngine.Ast.Visitors;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// The catalog columns a read statement can reach through its governed table references (#1681). A governed derived table then projects
/// only the catalog columns whose name the statement spells somewhere, instead of every catalog column.
/// <para>
/// The analysis is deliberately name-based and scope-free: every identifier of the statement (column references in any scope, aliases,
/// <c>USING</c> columns, function names, qualifiers) is a candidate, compared case-insensitively, so a reference through a correlated
/// subquery, a CTE, a join key, <c>ORDER BY</c>, <c>GROUP BY</c>, <c>HAVING</c>, a window or a set operation is always covered. Policies
/// need nothing from the projection: row filters, tenant predicates, per-cell conditions and flag joins read the physical table inside
/// the derived table. Over-inclusion only costs text.
/// </para>
/// <para>
/// Fail closed: there is no demand (every catalog column is projected, as before) for any statement whose column use is not spelled
/// out as identifiers: a statement other than SELECT, a wildcard (<c>*</c>, <c>t.*</c>), <c>TABLE t</c>, a <c>NATURAL</c> join, a
/// star argument other than <c>COUNT(*)</c>, <c>COLUMNS(...)</c>, or a column reference that names a table source (a whole-row
/// reference such as <c>SELECT t FROM t</c> or <c>to_json(t)</c>). Catalog columns with a non-ASCII name are never pruned. Only the
/// table references of the analyzed tree are pruned (reference identity); a table source the security visitor builds itself keeps the
/// full projection.
/// </para>
/// </summary>
internal sealed class ProjectionDemand
{
    private readonly HashSet<string> _names;
    private readonly HashSet<NamedTableSource> _tables;

    private ProjectionDemand(HashSet<string> names, HashSet<NamedTableSource> tables)
    {
        _names = names;
        _tables = tables;
    }

    /// <summary>True when <paramref name="table"/> is a table reference of the analyzed statement (the same instance).</summary>
    public bool Covers(NamedTableSource table) => _tables.Contains(table);

    /// <summary>
    /// True when the statement may reach the catalog column <paramref name="column"/> (case-insensitive, trailing blanks ignored). A name
    /// with a non-ASCII character is always needed: a dialect may fold or compare it in ways an ordinal comparison does not reproduce
    /// (accent-insensitive collations), so it is not pruned.
    /// </summary>
    public bool Needs(string column) => _names.Contains(Key(column)) || !System.Text.Ascii.IsValid(column);

    // SQL Server compares identifiers with blank padding ([c ] names the column c), so names that differ only in trailing blanks are
    // one name here. TrimEnd returns the same instance when there is nothing to trim.
    private static string Key(string name) => name.TrimEnd(' ');

    /// <summary>
    /// Analyzes <paramref name="statement"/>; <see langword="null"/> when its column use cannot be determined from identifiers alone (the
    /// caller keeps the full projection). <paramref name="additionalColumns"/> are columns the compile needs besides the statement text.
    /// </summary>
    public static ProjectionDemand? Analyze(SqlStatement statement, ImmutableArray<string> additionalColumns)
    {
        ArgumentNullException.ThrowIfNull(statement);
        if (statement is not SelectStatement)
        {
            return null;
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tables = new HashSet<NamedTableSource>(ReferenceEqualityComparer.Instance);
        var sourceNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var referenceNames = new List<SqlQualifiedName>();

        var stack = new Stack<SqlNode>();
        stack.Push(statement);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            switch (node)
            {
                case WildcardSelectItem:
                case TableQueryBody:
                case JoinedTableSource { Type: JoinType.Natural }:
                    return null;
                case SqlIdentifier identifier:
                    names.Add(Key(identifier.Value));
                    continue;
                case NamedTableSource table:
                    tables.Add(table);
                    sourceNames.Add(Key(table.Name.SimpleName));
                    if (table.Alias is { } alias) sourceNames.Add(Key(alias.Value));
                    break;
                case SubqueryTableSource subquery:
                    sourceNames.Add(Key(subquery.Alias.Value));
                    break;
                case LateralTableSource lateral:
                    sourceNames.Add(Key(lateral.Alias.Value));
                    break;
                case ColumnReference reference:
                    referenceNames.Add(reference.Name);
                    break;
                case FunctionCallExpression call when IsColumnSetFunction(call):
                    return null;
            }

            foreach (var child in node.EnumerateChildren())
            {
                stack.Push(child);
            }
        }

        // A column reference that names a table source may be a whole-row reference: its width is the whole projection.
        foreach (var name in referenceNames)
        {
            if (sourceNames.Contains(Key(name.SimpleName)))
            {
                return null;
            }
        }

        if (!additionalColumns.IsDefault)
        {
            foreach (var column in additionalColumns)
            {
                names.Add(Key(column));
            }
        }

        return new ProjectionDemand(names, tables);
    }

    // A call that selects columns without naming them: f(*) other than COUNT(*) (the star argument of COUNT means "rows"), and the
    // DuckDB star expression COLUMNS(...), should an operator ever allow it.
    private static bool IsColumnSetFunction(FunctionCallExpression call)
    {
        string name = call.Name.SimpleName;
        return (call.IsStar && !string.Equals(name, "count", StringComparison.OrdinalIgnoreCase))
            || string.Equals(name, "columns", StringComparison.OrdinalIgnoreCase);
    }
}
