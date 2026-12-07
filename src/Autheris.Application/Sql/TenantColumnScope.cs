namespace Autheris.Application.Sql;

using System;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// The tenant-column rule of governed SQL, shared by the statement rewriter, the tree query service and the decision trace so
/// enforcement and explanation never disagree on which tables are tenant scoped.
/// </summary>
internal static class TenantColumnScope
{
    /// <summary>True for a table whose source is an SQL source with an executable dialect (the only kind the rewriter scopes by tenant column).</summary>
    internal static bool IsExecutableSqlTable(TableMetadata table)
    {
        ArgumentNullException.ThrowIfNull(table);
        return table.Table.DataSourceType == DataSourceType.Sql &&
               DatabaseDialectExtensions.TryParseDialect(table.Table.SourceType, out var dialect) &&
               SqlDialectMapper.IsExecutable(dialect);
    }

    /// <summary>The fail-closed tenant-column lookup (throws for a required but missing tenant column of a non-exempt table).</summary>
    [Autheris.Application.Policy.Explain.TracesMechanism(Autheris.Domain.Model.DecisionTraceMechanism.TenantColumn)]
    internal static string? Require(TableMetadata table, SqlDataSourceOptions? options) =>
        TableMetadata.RequireTenantColumnOrThrow(table, options?.RequireTenantColumn == true, options?.TenantColumnExemptTables);

    /// <summary>The tenant column the statement is scoped by, or <c>null</c> when the table is not an executable SQL table or has none.</summary>
    internal static string? Resolve(TableMetadata table, SqlDataSourceOptions? options) =>
        IsExecutableSqlTable(table) ? Require(table, options) : null;
}
