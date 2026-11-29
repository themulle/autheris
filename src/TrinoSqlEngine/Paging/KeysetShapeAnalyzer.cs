namespace TrinoSqlEngine;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>The AST-level outcome of the keyset shape analysis. <see cref="Reason"/> is null when the statement is eligible.</summary>
internal readonly record struct KeysetShape(
    ImmutableArray<string> Columns,
    ImmutableArray<bool> Descending,
    ImmutableArray<NullOrdering> NullOrders,
    ImmutableArray<SqlIdentifier> ColumnIdentifiers,
    int LeadingCount,
    NamedTableSource? Table,
    SqlIdentifier? OuterQualifier,
    string? Reason);

/// <summary>
/// Decides, on the user tree, whether a root SELECT is a single-table read (or a 1-level structured-view wrapper
/// <c>SELECT * FROM (&lt;single-table-select&gt;) AS v [WHERE ...] ORDER BY ...</c>, issue #1294) ordered by zero or more
/// leading non-key columns followed by the full declared primary key (every column once, plain column references), so that
/// "rows after the last row" is a well-defined NULL-safe seek predicate (issue #1238).
/// </summary>
internal static class KeysetShapeAnalyzer
{
    public static KeysetShape Analyze(SqlStatement userTree, KeysetCandidate candidate)
    {
        if (candidate.KeyColumns.IsDefaultOrEmpty)
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        if (candidate.KeyColumns.Length > KeysetLimits.MaxKeyColumns)
        {
            return Reject(KeysetUnavailableReasons.KeyTooWide);
        }

        if (userTree is not SelectStatement { With: null, Pagination: null, OrderBy: { } orderBy, Body: QuerySpecification spec }
            || spec.Distinct || spec.GroupBy is not null || spec.Having is not null)
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        NamedTableSource table;
        QuerySpecification projectionSpec;
        SqlIdentifier? outerQualifier = null;

        if (spec.From is NamedTableSource directTable)
        {
            table = directTable;
            projectionSpec = spec;
        }
        else if (spec.Projections is [WildcardSelectItem { Qualifier: null }]
            && spec.From is SubqueryTableSource
            {
                Alias: { } derivedAlias,
                ColumnAliases: null,
                Subquery: SelectStatement
                {
                    With: null,
                    Pagination: null,
                    OrderBy: null,
                    Body: QuerySpecification { Distinct: false, GroupBy: null, Having: null, From: NamedTableSource innerTable } innerSpec
                }
            })
        {
            table = innerTable;
            projectionSpec = innerSpec;
            outerQualifier = derivedAlias;
        }
        else
        {
            return Reject(KeysetUnavailableReasons.Shape);
        }

        foreach (var projection in projectionSpec.Projections)
        {
            if (ContainsWindow(projection))
            {
                return Reject(KeysetUnavailableReasons.Window);
            }
        }

        if (orderBy.Elements.Count > KeysetLimits.MaxKeyColumns)
        {
            return Reject(KeysetUnavailableReasons.KeyTooWide);
        }

        if (orderBy.Elements.Count < candidate.KeyColumns.Length)
        {
            return Reject(KeysetUnavailableReasons.NotPrimaryKey);
        }

        int leadingCount = orderBy.Elements.Count - candidate.KeyColumns.Length;
        var columns = ImmutableArray.CreateBuilder<string>(orderBy.Elements.Count);
        var descending = ImmutableArray.CreateBuilder<bool>(orderBy.Elements.Count);
        var nullOrders = ImmutableArray.CreateBuilder<NullOrdering>(orderBy.Elements.Count);
        var identifiers = ImmutableArray.CreateBuilder<SqlIdentifier>(orderBy.Elements.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int idx = 0; idx < orderBy.Elements.Count; idx++)
        {
            var element = orderBy.Elements[idx];
            if (element.Expression is not ColumnReference reference)
            {
                return Reject(KeysetUnavailableReasons.NotPrimaryKey);
            }

            bool qualifierOk = outerQualifier is not null
                ? (reference.Name.Parts.Count == 1
                    || (reference.Name.Parts.Count == 2 && string.Equals(reference.Name.Parts[0].Value, outerQualifier.Value, StringComparison.OrdinalIgnoreCase)))
                : QualifierMatches(reference.Name, table);
            if (!qualifierOk)
            {
                return Reject(KeysetUnavailableReasons.NotPrimaryKey);
            }

            var identifier = reference.Name.Parts[^1];
            string? matchedKey = null;
            foreach (var name in candidate.KeyColumns)
            {
                if (string.Equals(name, identifier.Value, StringComparison.OrdinalIgnoreCase))
                {
                    matchedKey = name;
                    break;
                }
            }

            bool isTrailingPkSlot = idx >= leadingCount;
            if (isTrailingPkSlot)
            {
                if (matchedKey is null)
                {
                    return Reject(KeysetUnavailableReasons.NotPrimaryKey);
                }
            }
            else if (matchedKey is not null)
            {
                // A primary key column appearing before a non-key column cannot leave the full PK as the trailing suffix.
                return Reject(KeysetUnavailableReasons.NotPrimaryKey);
            }

            var canonicalName = matchedKey ?? identifier.Value;
            if (!seen.Add(canonicalName))
            {
                return Reject(KeysetUnavailableReasons.NotPrimaryKey);
            }

            columns.Add(canonicalName);
            descending.Add(element.Direction == SortDirection.Descending);
            nullOrders.Add(element.NullOrder);
            identifiers.Add(identifier);
        }

        foreach (var projection in projectionSpec.Projections)
        {
            // ORDER BY binds output aliases first: an alias that spells a keyset column must be that very column.
            if (projection is ColumnSelectItem { Alias: { } alias } item && seen.Contains(alias.Value)
                && !(item.Expression is ColumnReference same && string.Equals(same.Name.Parts[^1].Value, alias.Value, StringComparison.OrdinalIgnoreCase)))
            {
                return Reject(KeysetUnavailableReasons.AliasShadow);
            }
        }

        return new KeysetShape(
            columns.ToImmutable(),
            descending.ToImmutable(),
            nullOrders.ToImmutable(),
            identifiers.ToImmutable(),
            leadingCount,
            table,
            outerQualifier,
            null);
    }

    /// <summary>Effective NULL placement for a dialect, direction and explicit NULLS FIRST/LAST clause.</summary>
    public static bool EffectiveNullsFirst(TargetSqlDialect dialect, bool descending, NullOrdering nullOrder) =>
        nullOrder switch
        {
            NullOrdering.First => true,
            NullOrdering.Last => false,
            _ => dialect switch
            {
                // PostgreSQL & Oracle treat NULL as larger than every non-null value: ASC -> NULLS LAST, DESC -> NULLS FIRST.
                TargetSqlDialect.PostgreSql or TargetSqlDialect.Oracle => descending,
                // SQL Server & Databricks (Spark SQL) treat NULL as smaller than every non-null value: ASC -> NULLS FIRST, DESC -> NULLS LAST.
                TargetSqlDialect.SqlServer or TargetSqlDialect.Databricks => !descending,
                // DuckDB default_null_order = NULLS_LAST for both ASC and DESC.
                TargetSqlDialect.DuckDb => false,
                _ => descending
            }
        };

    /// <summary>The identifier a key column reference of the root block is qualified with: the alias, else the simple table name.</summary>
    public static SqlIdentifier QualifierOf(NamedTableSource table) => table.Alias ?? table.Name.Parts[^1];

    private static KeysetShape Reject(string reason) => new(default, default, default, default, 0, null, null, reason);

    private static bool QualifierMatches(SqlQualifiedName name, NamedTableSource table)
    {
        if (name.Parts.Count == 1)
        {
            return true;
        }

        if (table.Alias is { } alias)
        {
            return name.Parts.Count == 2 && string.Equals(name.Parts[0].Value, alias.Value, StringComparison.OrdinalIgnoreCase);
        }

        // Unaliased: the column may be qualified with a trailing part sequence of the table name (t.id or schema.t.id).
        int qualifierLength = name.Parts.Count - 1;
        if (qualifierLength > table.Name.Parts.Count)
        {
            return false;
        }

        for (int i = 0; i < qualifierLength; i++)
        {
            var written = name.Parts[i].Value;
            var declared = table.Name.Parts[table.Name.Parts.Count - qualifierLength + i].Value;
            if (!string.Equals(written, declared, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsWindow(SqlNode root)
    {
        var stack = new Stack<SqlNode>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var node = stack.Pop();
            if (node is FunctionCallExpression { Window: not null })
            {
                return true;
            }

            foreach (var child in node.EnumerateChildren())
            {
                stack.Push(child);
            }
        }

        return false;
    }
}
