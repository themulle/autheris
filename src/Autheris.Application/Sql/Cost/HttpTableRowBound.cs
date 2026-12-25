namespace Autheris.Application.Sql.Cost;

using System.Collections.Generic;
using Autheris.Application.Sql;
using Autheris.Domain.Model;
using TrinoSqlEngine.Analysis;

/// <summary>
/// #1924: the row bound of a statement that reads exactly one declarative HTTP table once, without CTE, join or set operation (declared expected rows, or the pages a paginated
/// table can fetch). The bound caps the row limit the statement is priced at and the rows it may deliver alike, so a statement is never
/// priced below what it can return (#1924). It only lowers limits; every other statement has no bound.
/// </summary>
public static class HttpTableRowBound
{
    /// <summary>The bound of <paramref name="metadata"/> over <paramref name="tables"/> (the resolved referenced tables), or null.</summary>
    public static long? For(SqlQueryMetadata metadata, IReadOnlyList<TableMetadata> tables)
    {
        if (metadata is null ||
            tables is not { Count: 1 } ||
            metadata.StatementType != SqlStatementType.Select ||
            metadata.ReferencedTables.Count != 1 ||
            // a CTE, join or set operation can read the one table more than once: the rows it may deliver are not bounded by one read
            metadata.JoinCount > 0 || metadata.CrossJoinCount > 0 || metadata.SetOperationCount > 0 || metadata.HasRecursiveCte || metadata.CteNames is { Count: > 0 } ||
            !HttpEndpointParameterRules.IsOperationTable(tables[0].Table))
        {
            return null;
        }

        return HttpEndpointParameterRules.ResolveRowBound(tables[0].Table.HttpEndpoint);
    }

    /// <summary><paramref name="limit"/>, capped at <paramref name="bound"/> when there is one.</summary>
    public static SqlRowLimit Apply(SqlRowLimit limit, long? bound) =>
        bound is > 0 ? limit.CappedAt(bound.Value) : limit;
}
