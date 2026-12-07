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
    private readonly GovernedTreeProductReader? _productReader;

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
        var (reader, caller) = RequireProductExecution(principal, rootAccess, requireRootProduct: true, root.Relations.Count);

        var (intent, planned) = reader.PlanRead(root, rootAccess);
        if (planned.Ordering == DefaultOrderingKind.None && root.Offset > 0)
        {
            throw GovernedTreeProductReader.UnorderedProductPaging();
        }

        using var lease = await AcquireReadSlotAsync(memo, rootAccess, ct).ConfigureAwait(false);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = await reader.RunAsync(planned, caller, rootAccess, ct).ConfigureAwait(false);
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
        var (reader, caller) = RequireProductExecution(principal, access, requireRootProduct: true, relationCount: 0);

        var planned = reader.PlanCount(countRoot, access);

        using var lease = await AcquireReadSlotAsync(memo, access, ct).ConfigureAwait(false);
        var result = await reader.RunAsync(planned, caller, access, ct).ConfigureAwait(false);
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
    private (GovernedTreeProductReader Reader, ClaimsPrincipal Caller) RequireProductExecution(
        ClaimsPrincipal? principal,
        ResolvedTableAccess rootAccess,
        bool requireRootProduct,
        int relationCount)
    {
        if (_productReader is null
            || principal is null
            || relationCount > 0
            || !rootAccess.Decision.IsAllowed
            || !rootAccess.Metadata.Table.IsActive
            || (requireRootProduct && !ProductSource.IsProductSource(rootAccess.Metadata.Table.SourceName)))
        {
            throw new GatewayForbiddenException("Access denied.");
        }

        return (_productReader, principal);
    }

    private static JsonNode? ProductValueToJson(object? raw) =>
        raw is null or DBNull ? null : JsonSerializer.SerializeToNode(raw, raw.GetType());
}
