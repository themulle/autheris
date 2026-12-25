namespace Autheris.Application.Sql.Cost;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Federation.KeySet;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine.Analysis;

/// <summary>
/// #1924: the HTTP bounds a statement is priced with: the row bound of a single declarative HTTP table and the upstream requests of its
/// key-bound HTTP joins. The dry-run analysis and the execution admission both price through <see cref="Price"/>.
/// </summary>
public readonly record struct HttpStatementPricing(long? RowBound, long KeyRequests)
{
    /// <summary>The bounds of <paramref name="metadata"/> over its resolved <paramref name="tables"/>.</summary>
    public static HttpStatementPricing For(SqlQueryMetadata metadata, IReadOnlyList<TableMetadata> tables, GatewayOptions options) =>
        new(HttpTableRowBound.For(metadata, tables), HttpKeyBindingCost.RequestBound(metadata, tables, options?.WebSql?.CrossSource?.DynamicKeySet));

    /// <summary>The statement price: the row limit capped at the row bound, plus the request term.</summary>
    public int Price(SqlQueryMetadata metadata, SqlRowLimit rowLimit, SqlPagePricing? page, IReadOnlyList<WebSqlIndexHint>? indexHints, GatewayOptions options) =>
        HttpKeyBindingCost.Apply(
            WebSqlStatementCost.Estimate(metadata, HttpTableRowBound.Apply(rowLimit, RowBound), page, indexHints, options),
            KeyRequests,
            options.QueryCost);
}

/// <summary>
/// #1924: the upstream requests a statement may issue by binding join keys to the operation argument of a declarative HTTP table.
/// The bound is decided from the statement structure alone (join columns and catalog row hints), so the dry-run analysis and the execution
/// admission price a statement alike. It only adds cost: <c>requests * QueryCost:CostPerSingleRowLookup</c> on top of the row-limit price.
/// </summary>
public static class HttpKeyBindingCost
{
    /// <summary>The summed request bound of every HTTP table in <paramref name="tables"/> that a join column of the statement may bind.</summary>
    public static long RequestBound(SqlQueryMetadata metadata, IReadOnlyList<TableMetadata> tables, DynamicKeySetOptions? options)
    {
        if (metadata is null || tables is null || tables.Count < 2 || metadata.StatementType != SqlStatementType.Select)
        {
            return 0;
        }

        long total = 0;
        foreach (var table in tables)
        {
            total = SaturatingAdd(total, RequestBoundFor(metadata, tables, table, options));
        }

        return total;
    }

    /// <summary>
    /// The request estimate of one HTTP table: the keys are the largest row hint of the other tables (SQL <c>expected_rows</c>, HTTP
    /// <c>expectedRows</c> or pages), at most <see cref="DynamicKeySetOptions.MaxKeySetKeys"/>; one request per key, or one per batch (at
    /// most <see cref="DynamicKeySetOptions.MaxKeySetBatches"/>) for a repeatable column argument. Zero when no join column of the statement
    /// names an operation argument of the table, or when another table has no row hint.
    /// </summary>
    public static long RequestBoundFor(SqlQueryMetadata metadata, IReadOnlyList<TableMetadata> tables, TableMetadata table, DynamicKeySetOptions? options)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(tables);
        ArgumentNullException.ThrowIfNull(table);
        options ??= new DynamicKeySetOptions();

        var parameter = BoundParameter(metadata, table);
        if (parameter is null)
        {
            return 0;
        }

        // Without a row hint on every other table the key count is unknown before execution: no request term is added (the runtime
        // bounds MaxKeySetKeys / MaxKeySetBatches still apply), so an unknown driving size never prices the statement out.
        if (LargestOtherRowHint(tables, table) is not { } hint)
        {
            return 0;
        }

        long keys = Math.Min(Math.Max(0, options.MaxKeySetKeys), hint);

        bool batched = HttpKeyBinding.IsBatched(table, parameter);
        long requests = HttpKeyBinding.RequestCount(keys, batched, HttpKeyBinding.BatchSize(options));
        return batched ? Math.Min(requests, Math.Max(0, options.MaxKeySetBatches)) : requests;
    }

    /// <summary>
    /// The batch estimate a dry run reports for a key-set plan: the request bound of an HTTP binding, else one batch per 500 expected
    /// driving rows (#124).
    /// </summary>
    public static int? EstimatedBatches(KeySetJoinPlan plan, SqlQueryMetadata metadata, IReadOnlyList<ResolvedSourceTable> tables, DynamicKeySetOptions? options)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(tables);
        if (plan.BindsHttpArgument)
        {
            long requests = RequestBoundFor(metadata, tables.Select(static t => t.Metadata).ToList(), plan.DrivenTable.Metadata, options);
            return requests > 0 ? (int)Math.Min(int.MaxValue, requests) : null;
        }

        var drivingRows = plan.DrivingTable.Metadata.EffectiveExpectedRows;
        return drivingRows.HasValue ? Math.Max(1, (int)((drivingRows.Value + 499) / 500)) : null;
    }

    /// <summary><paramref name="cost"/> plus the request term, saturating at <see cref="int.MaxValue"/>.</summary>
    public static int Apply(int cost, long requests, QueryCostOptions? costOptions)
    {
        if (requests <= 0)
        {
            return cost;
        }

        long perRequest = Math.Max(0, (costOptions ?? new QueryCostOptions()).CostPerSingleRowLookup);
        long term = perRequest == 0 ? 0 : requests > long.MaxValue / perRequest ? long.MaxValue : requests * perRequest;
        return (int)Math.Min(int.MaxValue, SaturatingAdd(cost, term));
    }

    private static HttpEndpointParameter? BoundParameter(SqlQueryMetadata metadata, TableMetadata table)
    {
        if (metadata.JoinColumnReferences is not { Count: > 0 } joins || !HttpEndpointParameterRules.IsOperationTable(table.Table))
        {
            return null;
        }

        foreach (var join in joins)
        {
            // A filter on the argument of this table (a literal or bound equality) supplies it itself: no binding, no request term.
            // A filter on a column of another table that happens to carry the argument's name does not.
            if (HttpKeyBinding.FindParameter(table, join.ColumnName) is { } parameter &&
                !(metadata.FilterColumnReferences?.Any(f => string.Equals(f.ColumnName, parameter.Name, StringComparison.OrdinalIgnoreCase) && FiltersTable(metadata, table, f.TableOrAlias)) ?? false))
            {
                return parameter;
            }
        }

        return null;
    }

    private static bool FiltersTable(SqlQueryMetadata metadata, TableMetadata table, string? qualifier) =>
        string.IsNullOrEmpty(qualifier) ||
        metadata.ReferencedTables.Any(t =>
            string.Equals(t.TableName, table.Table.TableName, StringComparison.OrdinalIgnoreCase) &&
            (string.Equals(t.Alias ?? t.TableName, qualifier, StringComparison.OrdinalIgnoreCase) || string.Equals(t.FullName, qualifier, StringComparison.OrdinalIgnoreCase)));

    private static long? LargestOtherRowHint(IReadOnlyList<TableMetadata> tables, TableMetadata table)
    {
        long largest = 0;
        foreach (var other in tables)
        {
            if (ReferenceEquals(other, table))
            {
                continue;
            }

            long? hint = HttpEndpointParameterRules.IsOperationTable(other.Table)
                ? HttpEndpointParameterRules.ResolveRowBound(other.Table.HttpEndpoint) ?? other.EffectiveExpectedRows
                : other.EffectiveExpectedRows;
            if (hint is not > 0)
            {
                return null;
            }

            largest = Math.Max(largest, hint.Value);
        }

        return largest > 0 ? largest : null;
    }

    private static long SaturatingAdd(long a, long b) => a > long.MaxValue - b ? long.MaxValue : a + b;
}
