namespace Autheris.Application.Sql.Tree;

using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Products;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Plans and runs the governed <c>SELECT</c> of a data product root. It hands the planned text to the governed SQL service and never
/// puts it into a command, so planner output and command assignment stay in separate types.
/// </summary>
internal sealed class GovernedTreeProductReader(IGovernedSqlExecutionService governedSql, IGovernedTableReadPlanner planner)
{
    private readonly IGovernedSqlExecutionService _governedSql = governedSql;
    private readonly IGovernedTableReadPlanner _planner = planner;

    public (TableReadIntent Intent, PlannedTableRead Planned) PlanRead(TreeQueryNode root, ResolvedTableAccess access)
    {
        var intent = BuildProductIntent(root, access.Metadata, access.Decision, root.ExecutionLimit ?? root.Limit, root.Offset);
        try
        {
            return (intent, _planner.Plan(intent, access.Metadata, access.Decision));
        }
        catch (UnorderedPagingException)
        {
            throw UnorderedProductPaging();
        }
        catch (UnauthorizedAccessException)
        {
            throw new GatewayForbiddenException("Access denied.");
        }
        catch (ArgumentException)
        {
            throw UnavailableColumn();
        }
    }

    public PlannedTableRead PlanCount(TreeQueryNode countRoot, ResolvedTableAccess access)
    {
        var intent = BuildProductIntent(countRoot, access.Metadata, access.Decision, limit: 1, offset: 0);
        try
        {
            return _planner.PlanCount(intent, access.Metadata, access.Decision);
        }
        catch (UnauthorizedAccessException)
        {
            throw new GatewayForbiddenException("Access denied.");
        }
        catch (ArgumentException)
        {
            throw UnavailableColumn();
        }
    }

    private static TableReadIntent BuildProductIntent(TreeQueryNode node, TableMetadata metadata, TableAccessDecision decision, int limit, int offset)
    {
        var columns = new List<string>(node.Columns.Count);
        foreach (var requested in node.Columns)
        {
            columns.Add(ResolveProductColumn(metadata, decision, requested));
        }

        var orderBy = new List<TableOrderBy>(node.OrderBy.Count);
        foreach (var order in node.OrderBy)
        {
            orderBy.Add(new TableOrderBy(ResolveProductColumn(metadata, decision, order.Column), order.Descending));
        }

        TableFilterClause? filter = null;
        if (node.Where is not null)
        {
            try
            {
                filter = TreeFilterClauseBuilder.Build(node.Where, name =>
                {
                    var column = metadata.GetColumn(name?.Trim() ?? string.Empty);
                    return column is null || decision.GetEffectiveColumnAccess(column.ColumnName, metadata) == ColumnAccessLevel.Deny
                        ? null
                        : new ColumnRef(column.ColumnName, ColumnValueKinds.FromDataType(column.DataType), ColumnValueKinds.IsDateOnly(column.DataType));
                });
            }
            catch (AggregationColumnUnavailableException)
            {
                // Absent and denied filter columns answer alike.
                throw UnavailableColumn();
            }
        }

        return new TableReadIntent(metadata.Identifier, columns, filter, orderBy, limit, offset, SqlTransports.Rest);
    }

    /// <summary>The catalog spelling of a readable column; an unknown, hostile or denied name fails with one uniform error.</summary>
    private static string ResolveProductColumn(TableMetadata metadata, TableAccessDecision decision, string requested)
    {
        var column = metadata.GetColumn(requested?.Trim() ?? string.Empty)?.ColumnName;
        if (column is null
            || !SqlIdentifierGuard.IsValidIdentifier(column)
            || decision.GetEffectiveColumnAccess(column, metadata) == ColumnAccessLevel.Deny)
        {
            throw UnavailableColumn();
        }

        return column;
    }

    public async Task<GovernedSqlResult> RunAsync(
        PlannedTableRead planned,
        ClaimsPrincipal caller,
        ResolvedTableAccess access,
        CancellationToken ct)
    {
        var request = new GovernedSqlQueryRequest(
            planned.Sql,
            Parameters: null,
            Transport: SqlTransports.Rest,
            PlannedTableRead: true)
        {
            GatewayParameters = planned.Parameters.Count > 0 ? planned.Parameters : null,
            // the tree query records its own table audit entry and usage fact for the product read
            CallerRecords = CallerRecordedFacts.Both
        };
        try
        {
            return await _governedSql.ExecuteQueryBufferedAsync(request, caller, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TableNotFoundException or UnauthorizedAccessException or GatewayForbiddenException)
        {
            // The inner layer answers like the channel's own denial: one fixed text, no existence oracle.
            throw new GatewayForbiddenException("Access denied.");
        }
    }

    internal static GatewayInvalidQueryException UnavailableColumn() =>
        new("The requested property does not exist or is not accessible.", "INVALID_QUERY");

    internal static GatewayInvalidQueryException UnorderedProductPaging() =>
        new("The table cannot be read in a stable order.", "INVALID_QUERY_OPTION");
}
