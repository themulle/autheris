namespace Autheris.Application.DataSources.Services;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Total count and keyset paging of the REST data API. The count is the governed count statement of the shared planner (the path GraphQL and
/// OData use), so the row policy and the client filter apply exactly as to the page. Keyset cursors are the signed,
/// context-bound cursors of <see cref="IKeysetCursorEncoder"/>, bound to this surface by <see cref="KeysetCursorContextFactory.ForDataApi"/>.
/// </summary>
public sealed partial class GovernedDataQueryService
{
    /// <summary>The key a page is ordered and continued by, the cursor context, and the decoded seek of an <c>after</c> request.</summary>
    private sealed record KeysetPlan(IReadOnlyList<string> Columns, KeysetCursorContext Context, TableFilterClause? Seek);

    /// <summary>
    /// The keyset of this request, or null when the page is not in declared key order (explicit <c>orderBy</c>, no usable key). An
    /// <c>after</c> cursor that cannot be honoured fails closed: combined with <c>offset</c> or <c>orderBy</c> (invalid query), without a
    /// usable key (keyset unavailable) or not verifying for this caller and request shape (invalid cursor).
    /// </summary>
    private KeysetPlan? ResolveKeyset(
        DatasetQueryRequest request,
        TableMetadata metadata,
        TableAccessDecision decision,
        RequestContext context,
        bool isCrossSource)
    {
        var hasAfter = !string.IsNullOrWhiteSpace(request.After);
        if (hasAfter && (request.Offset > 0 || !string.IsNullOrWhiteSpace(request.OrderBy)))
        {
            throw new ArgumentException("A keyset cursor cannot be combined with offset or orderBy.", nameof(request));
        }

        if (!string.IsNullOrWhiteSpace(request.OrderBy))
        {
            return null;
        }

        var key = isCrossSource || _cursorEncoder is null ? null : ResolveKeysetKey(metadata, decision);
        if (key is null)
        {
            return hasAfter
                ? throw new KeysetStreamingUnavailableException("KEYSET_STREAMING_UNAVAILABLE: The table has no key usable for keyset paging.")
                : null;
        }

        var cursorContext = KeysetCursorContextFactory.ForDataApi(
            metadata,
            key.Columns,
            context.User.GetUserSid()?.Value,
            request.FilterExpression,
            request.SelectColumns,
            key.Directions);

        if (!hasAfter)
        {
            return new KeysetPlan(key.Columns, cursorContext, null);
        }

        // Signature, expiry, key, caller, table and request shape are verified before any value is used.
        var values = _cursorEncoder!.DecodeCursor(request.After!, metadata, cursorContext);
        return new KeysetPlan(key.Columns, cursorContext, BuildSeek(metadata, key, values));
    }

    /// <summary>
    /// The stream key (the key the cursor encoder validates) when every column is Clear for the caller and it equals the caller's default read
    /// ordering (same columns, same declared directions). Otherwise null: the page order of existing callers never changes for keyset paging.
    /// </summary>
    /// <summary>#1860: a planned read on the request's channel that carries the decision made above (no second decision).</summary>
    private static GovernedSqlQueryRequest PlannedRead(string sql, IReadOnlyDictionary<string, object?> parameters, string? transport, TableMetadata metadata, TableAccessDecision decision) =>
        PlannedReadRequests.Create(sql, parameters, transport, IngressChannels.FromTransportName(transport), metadata, decision);

    internal static BulkStreamKey? ResolveKeysetKey(TableMetadata metadata, TableAccessDecision decision)
    {
        var key = BulkStreamKey.TryResolve(metadata);
        if (key is null || key.Columns.Count == 0)
        {
            return null;
        }

        var ordering = DefaultReadOrdering.Resolve(metadata, decision);
        if (ordering.Terms.Count != key.Columns.Count)
        {
            return null;
        }

        for (var i = 0; i < key.Columns.Count; i++)
        {
            var column = metadata.GetColumn(key.Columns[i]);
            if (column is null || decision.GetEffectiveColumnAccess(column.ColumnName, metadata) != ColumnAccessLevel.Clear)
            {
                return null;
            }

            var term = ordering.Terms[i];
            if (!string.Equals(term.Name, column.ColumnName, StringComparison.OrdinalIgnoreCase) || term.Descending != key.IsDescending(i))
            {
                return null;
            }
        }

        return key;
    }

    /// <summary>
    /// The seek past the cursor row in key order: <c>k1 &gt; @cursor_0 OR (k1 = @cursor_0 AND k2 &gt; @cursor_1) ...</c>, with <c>&lt;</c>
    /// for a descending column. Values travel as parameters. The seek constrains no column for the required-filter rule.
    /// </summary>
    internal static TableFilterClause BuildSeek(TableMetadata metadata, BulkStreamKey key, IReadOnlyDictionary<string, object?> values)
    {
        var parameters = new Dictionary<string, object?>(StringComparer.Ordinal);
        var quoted = new string[key.Columns.Count];
        var names = new string[key.Columns.Count];
        for (var i = 0; i < key.Columns.Count; i++)
        {
            var canonical = metadata.GetColumn(key.Columns[i])!.ColumnName;
            quoted[i] = DataApiFilterTranslator.QuoteIdentifier(canonical);
            names[i] = "@cursor_" + i.ToString(CultureInfo.InvariantCulture);
            parameters[names[i]] = values[canonical];
        }

        var sb = new StringBuilder();
        for (var i = 0; i < key.Columns.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(" OR ");
            }

            sb.Append('(');
            for (var j = 0; j < i; j++)
            {
                sb.Append(quoted[j]).Append(" = ").Append(names[j]).Append(" AND ");
            }

            sb.Append(quoted[i]).Append(key.IsDescending(i) ? " < " : " > ").Append(names[i]).Append(')');
        }

        var predicate = sb.ToString();
        var referenced = key.Columns.Select(c => metadata.GetColumn(c)!.ColumnName).ToArray();
        return new TableFilterClause(predicate, parameters, referenced)
        {
            TrinoSqlFactory = _ => predicate,
            ConstrainedColumns = Array.Empty<string>()
        };
    }

    /// <summary>The client filter AND the seek. Only the client filter's constrained columns count for required filters.</summary>
    internal static TableFilterClause CombineWithSeek(TableFilterClause? filter, TableFilterClause seek)
    {
        if (filter is null)
        {
            return seek;
        }

        var parameters = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var (name, value) in filter.Parameters)
        {
            parameters[name] = value;
        }

        foreach (var (name, value) in seek.Parameters)
        {
            parameters[name] = value;
        }

        var referenced = filter.ReferencedColumns.Concat(seek.ReferencedColumns).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var seekPredicate = seek.GetTrinoPredicate();
        return new TableFilterClause($"({filter.SqlPredicate}) AND ({seek.SqlPredicate})", parameters, referenced)
        {
            TrinoSqlFactory = resolver => $"({filter.GetTrinoPredicate(resolver)}) AND ({seekPredicate})",
            ConstrainedColumns = filter.ConstrainedColumns
        };
    }

    /// <summary>A cursor for the last row of the page, or null when the projection does not carry every key column.</summary>
    private string? IssueNextCursor(KeysetPlan keyset, IReadOnlyDictionary<string, object?> lastRow)
    {
        var values = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in keyset.Columns)
        {
            if (!TryGetValueIgnoreCase(lastRow, column, out var value))
            {
                return null;
            }

            values[column] = value;
        }

        return _cursorEncoder!.EncodeCursor(values, keyset.Context);
    }

    private static bool TryGetValueIgnoreCase(IReadOnlyDictionary<string, object?> row, string column, out object? value)
    {
        if (row.TryGetValue(column, out value))
        {
            return true;
        }

        foreach (var (name, candidate) in row)
        {
            if (string.Equals(name, column, StringComparison.OrdinalIgnoreCase))
            {
                value = candidate;
                return true;
            }
        }

        value = null;
        return false;
    }

    /// <summary>
    /// The governed count statement over the same decision and client filter (never the seek), run on the governed single-source path.
    /// A table that routes cross-source cannot be counted there and fails closed.
    /// </summary>
    private async Task<long> CountAsync(
        DatasetQueryRequest request,
        TableMetadata metadata,
        TableAccessDecision decision,
        TableFilterClause? filter,
        RequestContext context,
        CancellationToken ct)
    {
        var planned = _planner.PlanCount(
            new TableReadIntent(request.Table, request.SelectColumns, filter, null, Limit: 1, Transport: request.Transport),
            metadata,
            decision);

        GovernedSqlResult result;
        try
        {
            result = await _sqlExecutionService.ExecuteQueryBufferedAsync(
                PlannedRead(planned.Sql, planned.Parameters, request.Transport, metadata, decision),
                context.User,
                ct).ConfigureAwait(false);
        }
        catch (CrossSourceRoutingException)
        {
            throw new TotalCountUnavailableException();
        }

        if (result.Rows.Count == 0)
        {
            return 0;
        }

        var first = result.Rows[0];
        var value = first.TryGetValue(GovernedTableReadPlanner.CountColumnAlias, out var named) ? named : first.Values.FirstOrDefault();
        return Convert.ToInt64(value, CultureInfo.InvariantCulture);
    }
}
