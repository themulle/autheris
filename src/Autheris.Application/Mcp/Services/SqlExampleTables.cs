namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The hidden columns of every table a SQL example reads. The tables come from the SQL analysis that also guards <c>query_sql</c>; a statement
/// that cannot be analysed, reads no table or reads one the caller does not see has no entry, and its example is dropped.
/// </summary>
internal static class SqlExampleTables
{
    /// <param name="queries">Examples whose text is SQL.</param>
    /// <param name="defaultDataSource">The data source of a table name without one, as for <c>query_sql</c>.</param>
    /// <param name="knownVisible">Tables the caller is already known to see (the owners of the examples).</param>
    /// <param name="filterVisible">The subset of the tables that is visible to the caller.</param>
    /// <param name="hiddenColumnsOf">Columns of a visible table the caller must not see; <c>null</c> marks the table unusable.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<IReadOnlyDictionary<string, IReadOnlySet<string>>> HiddenColumnsAsync(
        IEnumerable<GoldenQuery> queries,
        string? defaultDataSource,
        IReadOnlySet<TableIdentifier> knownVisible,
        Func<IReadOnlyList<TableIdentifier>, CancellationToken, Task<IReadOnlySet<TableIdentifier>>> filterVisible,
        Func<TableIdentifier, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        CancellationToken ct)
    {
        var result = new Dictionary<string, IReadOnlySet<string>>(StringComparer.Ordinal);
        var tablesByText = new Dictionary<string, IReadOnlyList<TableIdentifier>>(StringComparer.Ordinal);
        foreach (var text in queries.Select(static q => q.QueryText).Distinct(StringComparer.Ordinal))
        {
            var tables = McpDataTargetResolver.ResolveSqlTables(text, sqlEngine: null, defaultDataSource)
                ?? McpDataTargetResolver.ResolveSqlTables(GoldenQueryService.CleanedText(text), sqlEngine: null, defaultDataSource);
            if (tables is { Count: > 0 } && !tables.Contains(McpDataTargetResolver.SqlNoTable))
            {
                tablesByText[text] = tables.Select(t => CatalogObjectNames.Expand(CatalogObjectNames.ExpandSemanticSqlReference(t, defaultDataSource))).Distinct().ToList();
            }
        }

        if (tablesByText.Count == 0)
        {
            return result;
        }

        var all = tablesByText.Values.SelectMany(static t => t).Distinct().ToList();
        var others = all.Where(t => !knownVisible.Contains(t)).ToList();
        var visible = others.Count == 0 ? knownVisible : (await filterVisible(others, ct).ConfigureAwait(false)).Concat(knownVisible).ToHashSet();
        var hiddenByTable = new Dictionary<TableIdentifier, IReadOnlySet<string>>();
        foreach (var table in all.Where(visible.Contains))
        {
            if (await hiddenColumnsOf(table, ct).ConfigureAwait(false) is { } hidden)
            {
                hiddenByTable[table] = hidden;
            }
        }

        foreach (var (text, tables) in tablesByText)
        {
            if (tables.All(hiddenByTable.ContainsKey))
            {
                result[text] = tables.SelectMany(t => hiddenByTable[t]).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }

        return result;
    }
}
