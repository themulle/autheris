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
/// Data product roots: a product is not backed by a connection of its own, so its root field is planned as a governed
/// <c>SELECT</c> and run through the governed SQL service, exactly like a REST table read. The channel decision, audit entry and
/// <c>http:graphql</c> step-up have already run before this branch; the inner layers are the federated ones REST and OData have.
/// </summary>
public sealed partial class GovernedTreeQueryService
{
    private readonly IGovernedSqlExecutionService? _governedSql;
    private readonly IGovernedTableReadPlanner? _readPlanner;

    private static bool IsProductTree(Dictionary<TableIdentifier, ResolvedTableAccess> resolved)
    {
        foreach (var access in resolved.Values)
        {
            if (ProductSource.IsProductSource(access.Metadata.Table.SourceName))
            {
                return true;
            }
        }

        return false;
    }

    private async Task<JsonDocument> ExecuteProductRootAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode root,
        ResolvedTableAccess rootAccess,
        OperationMemo memo,
        ITreeExecutionObserver? observer,
        CancellationToken ct)
    {
        var (governedSql, planner, caller) = RequireProductExecution(principal, rootAccess, requireRootProduct: true, root.Relations.Count);

        var intent = BuildProductIntent(root, rootAccess.Metadata, rootAccess.Decision, root.ExecutionLimit ?? root.Limit, root.Offset);
        PlannedTableRead planned;
        try
        {
            planned = planner.Plan(intent, rootAccess.Metadata, rootAccess.Decision);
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

        if (planned.Ordering == DefaultOrderingKind.None && root.Offset > 0)
        {
            throw UnorderedProductPaging();
        }

        using var lease = await AcquireReadSlotAsync(memo, rootAccess, ct).ConfigureAwait(false);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = await RunProductAsync(governedSql, planned, caller, rootAccess, ct).ConfigureAwait(false);
        sw.Stop();

        if (result.Truncated && result.Rows.Count < intent.Limit)
        {
            throw new GatewaySecurityException("The read exceeds the row limit of this data source; reduce the page size.", "ROW_LIMIT_EXCEEDED");
        }

        // The rows are already masked and filtered by the governed pipeline; they are only shaped into the response keys here.
        var array = new JsonArray();
        foreach (var source in result.Rows)
        {
            var row = new JsonObject();
            foreach (var column in planned.ColumnsToSelect)
            {
                source.TryGetValue(column, out var raw);
                row[column] = ProductValueToJson(raw);
            }

            array.Add(row);
        }

        RecordTreeUsage(rootAccess, Autheris.Application.Usage.UsageOutcome.Allow, result.Rows.Count, true, result.SourceStats);
        observer?.OnReport(new TreeExecutionReport(sw.Elapsed, result.Rows.Count, [], []));

        var json = array.ToJsonString();
        return JsonDocument.Parse(json);
    }

    private async Task<long> CountProductAsync(
        ClaimsPrincipal? principal,
        TreeQueryNode countRoot,
        ResolvedTableAccess access,
        OperationMemo memo,
        CancellationToken ct)
    {
        var (governedSql, planner, caller) = RequireProductExecution(principal, access, requireRootProduct: true, relationCount: 0);

        var intent = BuildProductIntent(countRoot, access.Metadata, access.Decision, limit: 1, offset: 0);
        PlannedTableRead planned;
        try
        {
            planned = planner.PlanCount(intent, access.Metadata, access.Decision);
        }
        catch (UnauthorizedAccessException)
        {
            throw new GatewayForbiddenException("Access denied.");
        }
        catch (ArgumentException)
        {
            throw UnavailableColumn();
        }

        using var lease = await AcquireReadSlotAsync(memo, access, ct).ConfigureAwait(false);
        var result = await RunProductAsync(governedSql, planned, caller, access, ct).ConfigureAwait(false);
        if (result.Rows.Count == 0)
        {
            return 0;
        }

        var first = result.Rows[0];
        var value = first.TryGetValue(GovernedTableReadPlanner.CountColumnAlias, out var named) ? named : first.Values.FirstOrDefault();
        long count;
        try
        {
            count = Convert.ToInt64(value, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is FormatException or InvalidCastException or OverflowException)
        {
            throw new InvalidOperationException("The count statement returned a non-numeric result.");
        }

        if (count < 0)
        {
            throw new InvalidOperationException("The count statement returned a non-numeric result.");
        }

        return count;
    }

    /// <summary>Fail closed: a product read needs the governed SQL path, a caller, an active product and no relations.</summary>
    private (IGovernedSqlExecutionService GovernedSql, IGovernedTableReadPlanner Planner, ClaimsPrincipal Caller) RequireProductExecution(
        ClaimsPrincipal? principal,
        ResolvedTableAccess rootAccess,
        bool requireRootProduct,
        int relationCount)
    {
        if (_governedSql is null
            || _readPlanner is null
            || principal is null
            || relationCount > 0
            || !rootAccess.Decision.IsAllowed
            || !rootAccess.Metadata.Table.IsActive
            || (requireRootProduct && !ProductSource.IsProductSource(rootAccess.Metadata.Table.SourceName)))
        {
            throw new GatewayForbiddenException("Access denied.");
        }

        return (_governedSql, _readPlanner, principal);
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

    private static async Task<GovernedSqlResult> RunProductAsync(
        IGovernedSqlExecutionService governedSql,
        PlannedTableRead planned,
        ClaimsPrincipal caller,
        ResolvedTableAccess access,
        CancellationToken ct)
    {
        var request = new GovernedSqlQueryRequest(
            planned.Sql,
            planned.Parameters.Count > 0 ? planned.Parameters : null,
            Transport: SqlTransports.Rest,
            PlannedTableRead: true);
        try
        {
            return await governedSql.ExecuteQueryBufferedAsync(request, caller, access.Tenant, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TableNotFoundException or UnauthorizedAccessException or GatewayForbiddenException)
        {
            // The inner layer answers like the channel's own denial: one fixed text, no existence oracle.
            throw new GatewayForbiddenException("Access denied.");
        }
    }

    private static JsonNode? ProductValueToJson(object? raw) =>
        raw is null or DBNull ? null : JsonSerializer.SerializeToNode(raw, raw.GetType());

    private static GatewayInvalidQueryException UnavailableColumn() =>
        new("The requested property does not exist or is not accessible.", "INVALID_QUERY");

    private static GatewayInvalidQueryException UnorderedProductPaging() =>
        new("The table cannot be read in a stable order.", "INVALID_QUERY_OPTION");
}
