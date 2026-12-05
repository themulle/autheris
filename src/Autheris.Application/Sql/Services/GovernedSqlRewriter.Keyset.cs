namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;

public sealed partial class GovernedSqlRewriter
{
    /// <summary>
    /// The declared primary key (or non-nullable unique indexes when no primary key is declared) of the one table a paged statement reads,
    /// or null when keyset continuation can never apply: not exactly one table, a metric view, no declared key or eligible unique index,
    /// a key wider than the limit, a dialect without a proven seek ordering, or (Oracle) a text key whose comparison and ordering may use
    /// different collations.
    /// </summary>
    internal static KeysetCandidate? KeysetCandidateFor(
        IReadOnlyDictionary<TableIdentity, TableMetadata> decidedTableMetadata,
        TargetSqlDialect dialect)
    {
        if (decidedTableMetadata.Count != 1
            || dialect is not (TargetSqlDialect.PostgreSql or TargetSqlDialect.SqlServer or TargetSqlDialect.DuckDb or TargetSqlDialect.Databricks or TargetSqlDialect.Oracle))
        {
            return null;
        }

        var table = decidedTableMetadata.Values.First();
        if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            return null;
        }

        if (table.PrimaryKeyColumns.Count > 0)
        {
            if (table.PrimaryKeyColumns.Count > KeysetLimits.MaxKeyColumns
                || !AreKeyColumnsEligibleForDialect(table, table.PrimaryKeyColumns, dialect, requireNonNullable: false))
            {
                return null;
            }

            return new KeysetCandidate(table.PrimaryKeyColumns.ToImmutableArray());
        }

        var uniqueKeys = ResolveEligibleUniqueIndexes(table, dialect);
        if (uniqueKeys.Count == 0)
        {
            return null;
        }

        var alternates = uniqueKeys.Count > 1
            ? uniqueKeys.Skip(1).ToImmutableArray()
            : ImmutableArray<ImmutableArray<string>>.Empty;
        return new KeysetCandidate(uniqueKeys[0], alternates);
    }

    /// <summary>
    /// Resolves the default tiebreaker key columns for a single active catalog table (declared primary key, else the first eligible
    /// non-nullable unique index ordered by fewest columns then declared order) so structured <c>view.orderBy</c> can append deterministic
    /// tie-breakers for keyset continuation.
    /// </summary>
    internal static IReadOnlyList<string>? TryResolveDefaultKeysetKeyColumns(TableMetadata table)
    {
        if (table.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            return null;
        }

        if (table.PrimaryKeyColumns.Count is >= 1 and <= KeysetLimits.MaxKeyColumns)
        {
            return table.PrimaryKeyColumns;
        }

        var uniqueKeys = ResolveEligibleUniqueIndexes(table, dialect: null);
        return uniqueKeys.Count > 0 ? uniqueKeys[0] : null;
    }

    private static List<ImmutableArray<string>> ResolveEligibleUniqueIndexes(TableMetadata table, TargetSqlDialect? dialect)
    {
        var eligible = new List<ImmutableArray<string>>();
        if (table.Indexes.Count == 0)
        {
            return eligible;
        }

        foreach (var index in table.Indexes
                     .Where(static i => i is { IsUnique: true, Columns.Count: >= 1 and <= KeysetLimits.MaxKeyColumns })
                     .OrderBy(static i => i.Columns.Count))
        {
            if (AreKeyColumnsEligibleForDialect(table, index.Columns, dialect, requireNonNullable: true))
            {
                eligible.Add(index.Columns.ToImmutableArray());
            }
        }

        return eligible;
    }

    private static bool AreKeyColumnsEligibleForDialect(
        TableMetadata table,
        IReadOnlyList<string> keyColumns,
        TargetSqlDialect? dialect,
        bool requireNonNullable)
    {
        foreach (var key in keyColumns)
        {
            var column = table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, key, StringComparison.OrdinalIgnoreCase));
            if (column is null || column.DiscoveryHidden)
            {
                return false;
            }

            if (requireNonNullable && IsColumnDeclaredNullable(column))
            {
                return false;
            }

            if (dialect == TargetSqlDialect.Oracle
                && ColumnBindAdapter.Classify(column.DataType) is ColumnTypeClass.AnsiText or ColumnTypeClass.UnicodeText)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsColumnDeclaredNullable(TableColumn column)
    {
        if (column.Meta is null || !TryGetMetaValue(column.Meta, "nullable", out var raw) || string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        var trimmed = raw.Trim();
        return !(string.Equals(trimmed, "false", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "0", StringComparison.Ordinal)
            || string.Equals(trimmed, "no", StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryGetMetaValue(IReadOnlyDictionary<string, string> meta, string key, out string? value)
    {
        if (meta.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (var entry in meta)
        {
            if (string.Equals(entry.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = entry.Value;
                return true;
            }
        }

        value = null;
        return false;
    }
}
