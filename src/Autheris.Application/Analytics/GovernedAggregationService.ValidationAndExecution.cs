namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

public sealed partial class GovernedAggregationService
{
    private async Task<TableAccessDecision> ResolveDecisionAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TableMetadata metadata,
        AggregationQuery query,
        CancellationToken ct)
    {
        // MISC-06: a pre-evaluated decision is trusted only when the access decision point produced it; anything else is evaluated normally.
        if (query.PreEvaluatedDecision is { EvaluatedByPdp: true } preEvaluated)
        {
            return preEvaluated;
        }

        var secContext = SecurityPrincipalContext.FromPrincipal(principal);
        return await _pdp.DecideReadAsync(metadata, secContext, AccessTransport.Analytics, requestedColumns: null, _logger, ct).ConfigureAwait(false);
    }

    /// <summary>True when the aggregation is planned as SQL (the only path that refuses a group-key type). One helper so validation and execution cannot drift.</summary>
    private bool UsesPlanner(TableMetadata metadata) =>
        _sqlExecutionService != null && metadata.Table.DataSourceType == DataSourceType.Sql;

    /// <summary>I405-SC-01: refuses the first non-groupable group-key type of a planned SQL aggregation. Runs once, after all other validation.</summary>
    private void EnsureGroupKeysGroupable(IReadOnlyList<string> groupByColumns, TableMetadata metadata)
    {
        if (!UsesPlanner(metadata))
        {
            return;
        }

        foreach (var column in groupByColumns)
        {
            var colMeta = metadata.GetColumn(column);
            if (colMeta != null)
            {
                GroupKeyTypeFamilies.EnsureGroupable(colMeta.DataType, metadata.Dialect);
            }
        }
    }

    /// <summary>
    /// The deny details of a refused request. Fixed key set and order (I405-SC-07); a refused group-key type adds only the closed family
    /// literal and a fixed reason, never a type text or column name (I405-SC-02).
    /// </summary>
    private static Dictionary<string, object?> BuildValidationDenyDetails(Exception ex, AggregationQuery query)
    {
        var details = new Dictionary<string, object?>
        {
            ["is_allowed"] = false,
            ["reasons"] = new[] { ex.Message },
            ["group_by"] = query.GroupBy,
            ["filter"] = query.Where?.SqlPredicate
        };

        if (ex is AggregationGroupKeyNotSupportedException refused)
        {
            details["refusal_reason"] = "GROUP_KEY_TYPE_NOT_GROUPABLE";
            details["group_key_type_family"] = GroupKeyTypeFamilies.ToAuditLiteral(refused.Family);
        }

        return details;
    }

    private static List<string> ValidateAndResolveGroupBy(
        AggregationQuery query,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        var result = new List<string>();
        if (query.GroupBy is not { Count: > 0 })
        {
            return result;
        }

        foreach (var rawCol in query.GroupBy)
        {
            var colMeta = metadata.GetColumn(rawCol) ?? throw new AggregationColumnUnavailableException();

            var access = decision.GetEffectiveColumnAccess(colMeta.ColumnName, metadata);
            if (access == ColumnAccessLevel.Mask)
            {
                throw new MaskedAggregationException(colMeta.ColumnName);
            }

            if (access != ColumnAccessLevel.Clear)
            {
                throw new AggregationColumnUnavailableException();
            }

            if (!result.Contains(colMeta.ColumnName, StringComparer.OrdinalIgnoreCase))
            {
                result.Add(colMeta.ColumnName);
            }
        }

        return result;
    }

    private static List<AggregateSelection> ValidateAndResolveAggregates(
        AggregationQuery query,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        var result = new List<AggregateSelection>();
        if (query.Aggregates is not { Count: > 0 })
        {
            result.Add(new AggregateSelection(AggregateFunction.Count, null, "count"));
            return result;
        }

        foreach (var agg in query.Aggregates)
        {
            if (string.IsNullOrWhiteSpace(agg.Column) || agg.Column == "*")
            {
                if (agg.Function != AggregateFunction.Count)
                {
                    throw new ArgumentException($"Aggregate function '{agg.Function}' requires a target column.", nameof(query));
                }

                result.Add(new AggregateSelection(AggregateFunction.Count, null, agg.EffectiveAlias));
                continue;
            }

            var colMeta = metadata.GetColumn(agg.Column) ?? throw new AggregationColumnUnavailableException();

            var access = decision.GetEffectiveColumnAccess(colMeta.ColumnName, metadata);
            if (access == ColumnAccessLevel.Mask)
            {
                throw new MaskedAggregationException(colMeta.ColumnName);
            }

            if (access != ColumnAccessLevel.Clear)
            {
                throw new AggregationColumnUnavailableException();
            }

            if (agg.Function is AggregateFunction.Sum or AggregateFunction.Avg && !IsNumericType(colMeta.DataType))
            {
                throw new ArgumentException(
                    $"Aggregate function '{agg.Function}' requires a numeric column, but '{colMeta.ColumnName}' has type '{colMeta.DataType}'.",
                    nameof(query));
            }

            result.Add(new AggregateSelection(agg.Function, colMeta.ColumnName, agg.EffectiveAlias));
        }

        return result;
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"@[A-Za-z_][A-Za-z0-9_]*", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex ParameterPlaceholderRegex();

    private static void ValidateWhereClause(
        TableFilterClause? where,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        if (where == null)
        {
            return;
        }

        // the referenced-column set is a union, never a replacement. The text of the predicate is always scanned as well
        // (defence in depth), so a clause that arrives with a partial set (for example a metric filter combined with a request predicate)
        // is checked against every identifier of its text. Placeholders of bound parameters (@gq1) are not identifiers and are removed first; an @name without a bound parameter is still checked.
        // A clause that carries both a column set and bound parameters is generated text: there only identifiers that resolve to a table
        // column are added, so SQL keywords and function names in the generated text are not mistaken for unknown columns.
        var referenced = new HashSet<string>(where.ReferencedColumns ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        bool hadExplicitSet = referenced.Count > 0;
        if (!string.IsNullOrWhiteSpace(where.SqlPredicate))
        {
            // Only placeholders that name a bound parameter are removed; any other @name keeps its identifier and is checked.
            var parameters = where.Parameters;
            var text = parameters.Count == 0
                ? where.SqlPredicate
                : ParameterPlaceholderRegex().Replace(
                    where.SqlPredicate,
                    m => parameters.ContainsKey(m.Value[1..]) || parameters.ContainsKey(m.Value) ? " " : m.Value);
            foreach (var col in DataApiFilterTranslator.ExtractReferencedColumns(text, metadata))
            {
                if (hadExplicitSet && where.Parameters.Count > 0 && metadata.GetColumn(col) == null)
                {
                    continue;
                }

                referenced.Add(col);
            }
        }

        foreach (var col in referenced)
        {
            var colMeta = metadata.GetColumn(col) ?? throw new AggregationColumnUnavailableException();

            var access = decision.GetEffectiveColumnAccess(colMeta.ColumnName, metadata);
            if (access == ColumnAccessLevel.Mask)
            {
                throw new MaskedAggregationException(
                    colMeta.ColumnName,
                    $"Filtering on masked column '{colMeta.ColumnName}' in an aggregation query is forbidden.");
            }

            if (access != ColumnAccessLevel.Clear)
            {
                throw new AggregationColumnUnavailableException();
            }
        }
    }

    private static void ValidateOrderByClause(
        IReadOnlyList<TableOrderBy>? orderBy,
        IReadOnlyList<string> groupByColumns,
        IReadOnlyList<AggregateSelection> aggregates,
        TableMetadata metadata,
        TableAccessDecision decision)
    {
        if (orderBy is not { Count: > 0 })
        {
            return;
        }

        foreach (var item in orderBy)
        {
            if (groupByColumns.Contains(item.Column, StringComparer.OrdinalIgnoreCase) ||
                aggregates.Any(a => string.Equals(a.EffectiveAlias, item.Column, StringComparison.OrdinalIgnoreCase)) ||
                string.Equals(item.Column, "count", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(item.Column, GovernedTableReadPlanner.GroupCountColumnAlias, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var colMeta = metadata.GetColumn(item.Column);
            if (colMeta == null)
            {
                throw new AggregationColumnUnavailableException();
            }

            var orderAccess = decision.GetEffectiveColumnAccess(colMeta.ColumnName, metadata);
            if (orderAccess == ColumnAccessLevel.Mask)
            {
                throw new MaskedAggregationException(colMeta.ColumnName);
            }

            if (orderAccess != ColumnAccessLevel.Clear)
            {
                throw new AggregationColumnUnavailableException();
            }

            throw new ArgumentException(
                $"Aggregate ORDER BY column '{item.Column}' must be one of the GROUP BY columns or aggregate aliases.",
                nameof(orderBy));
        }
    }

    /// <summary>Maximum number of rows the in-memory aggregation branches read; reaching it fails closed (<c>AGGREGATION_ROW_CAP_EXCEEDED</c>).</summary>
    private const int InMemoryAggregationRowCap = 100_000;

    /// <summary>The buckets read from the source and whether the source itself cut groups off (the planner returned more than the group limit).</summary>
    private readonly record struct BucketRead(List<ComputedBucket> Buckets, bool SourceTruncated = false);

    private async Task<BucketRead> ExecuteAndBuildBucketsAsync(
        ClaimsPrincipal principal,
        TableMetadata metadata,
        TableAccessDecision decision,
        AggregationQuery query,
        IReadOnlyList<string> groupByColumns,
        IReadOnlyList<AggregateSelection> resolvedAggregates,
        CancellationToken ct)
    {
        // Issue #447 C4 (08): after the access decision the caller resolved, before the planner, executor or any read.
        await _transportGate.EnsureCatalogSourceAsync(
            Autheris.Application.Sql.Services.DataSourceAllowlistGuard.LogicalDataSource(metadata), ct).ConfigureAwait(false);

        //  (F-1): a SQL table is aggregated in the database by the governed planner, so no row cap applies. The in-memory branches
        // below serve the other source types and deployments without a SQL execution service.
        bool usePlanner = UsesPlanner(metadata);
        var executor = usePlanner ? null : _dataSourceExecutors?.FirstOrDefault(e => e.SupportedType == metadata.Table.DataSourceType);
        if (executor != null)
        {
            // Refused before the read: an aggregate over rows whose policy cannot be evaluated would answer 0.
            var rowPolicy = EffectiveTablePolicy.Of(decision, metadata);
            var mayAttest = Autheris.Domain.Connectors.ConnectorSecurityAttestation.MayAttest(metadata);
            if (!mayAttest)
            {
                rowPolicy.EnsureRowsCanBeFiltered();
            }

            var authorizedColumns = metadata.Columns
                .Where(c => decision.GetColumnAccess(c.ColumnName) != ColumnAccessLevel.Deny)
                .Select(c => c.ColumnName)
                .ToList();

            var execContext = new DataSourceExecutionContext(
                SourceName: metadata.Table.SourceName,
                Metadata: metadata,
                Principal: principal,
                AccessDecision: decision,
                Arguments: new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase),
                RequestedFields: authorizedColumns,
                RequestHeaders: null,
                Limit: InMemoryAggregationRowCap,
                Offset: 0,
                Items: new Dictionary<string, object?>(StringComparer.Ordinal) { ["SkipScopeRowClamp"] = true });

            var rawRows = await executor.ExecuteAsync(execContext, ct).ConfigureAwait(false);
            Autheris.Application.Policy.Protection.ProtectionClassReads.CountRead(decision);
            //  (F-1a): a read that fills the page cannot be told apart from a truncated read, and an aggregate over a truncated prefix is wrong.
            if (rawRows.Count >= InMemoryAggregationRowCap)
            {
                throw new AggregationRowCapExceededException();
            }

            var rlsRows = mayAttest && execContext.Attestation.RlsPushdownExecuted ? rawRows.ToList() : rowPolicy.FilterRows(rawRows.ToList());
            var filteredRows = FilterRowsByWhere(rlsRows, query.Where, metadata);
            return new BucketRead(BuildBucketsFromRows(filteredRows, groupByColumns, resolvedAggregates, metadata, query.TimeBuckets));
        }

        if (_gatewayExecutionService != null && _sqlExecutionService == null)
        {
            var (rows, _) = await _gatewayExecutionService.ExecuteTableQueryAsync(
                principal,
                query.Table,
                first: InMemoryAggregationRowCap,
                after: 0,
                ct: ct).ConfigureAwait(false);
            if (rows.Count >= InMemoryAggregationRowCap)
            {
                throw new AggregationRowCapExceededException();
            }

            var filteredRows = FilterRowsByWhere(rows.ToList(), query.Where, metadata);
            return new BucketRead(BuildBucketsFromRows(filteredRows, groupByColumns, resolvedAggregates, metadata, query.TimeBuckets));
        }

        if (_sqlExecutionService != null)
        {
            int sqlLimit = ResolveMaxGroupsCap(_analyticsOptions);

            TableFilterClause? trinoFilter = EnsureTrinoCapableFilter(query.Where, metadata);
            PlannedTableAggregate planned;
            try
            {
                planned = _planner.PlanAggregate(
                    new TableAggregateIntent(
                        query.Table,
                        groupByColumns,
                        resolvedAggregates,
                        trinoFilter,
                        query.OrderBy,
                        Limit: sqlLimit + 1,
                        Transport: query.Transport ?? SqlTransports.Rest,
                        TimeBuckets: query.TimeBuckets),
                    metadata,
                    decision);
            }
            catch (AggregationGroupKeyNotSupportedException ex)
            {
                // I405-SC-03: the planner's defense-in-depth refusal is audited exactly once (validation refusals never reach this point).
                await RecordAuditAsync(principal.GetUserSid()!.Value, query.Table, allowed: false, BuildValidationDenyDetails(ex, query), ct).ConfigureAwait(false);
                throw;
            }

            var sqlRequest = new GovernedSqlQueryRequest(
                planned.Sql,
                Parameters: null,
                Transport: query.Transport ?? SqlTransports.Rest,
                PlannedTableRead: true)
            {
                PlannerComposedRead = string.Equals(query.Transport, "graphql", StringComparison.OrdinalIgnoreCase),
                GatewayParameters = planned.Parameters.Count > 0 ? planned.Parameters : null,
                // A semantic query hands its own PDP decision (metric or semantic-product consent) to the planned read; the rewriter applies its row filters and masks.
                PlannedTableDecisions = PlannedDecisionOf(query, decision),
                // I398-SC-04: (max) text group keys are read under a fixed byte budget.
                ResultByteBudget = Autheris.Application.Sql.ResultByteBudget.GroupKeys, CallerRecords = CallerRecordedFacts.Audit,
            };

            var sqlResult = await _sqlExecutionService.ExecuteQueryBufferedAsync(sqlRequest, principal, ct).ConfigureAwait(false);
            if (sqlResult.Rows.Count > 0 && sqlResult.Rows[0].ContainsKey(planned.CountColumnAlias))
            {
                // The planner was asked for one group more than the limit, so a surplus group means the SQL cut groups off;
                // the governed row cap can also cut the result silently, which the Truncated flag reports.
                bool sourceTruncated = sqlResult.Truncated || sqlResult.Rows.Count > sqlLimit;
                var plannedRows = sqlResult.Rows.Count > sqlLimit ? sqlResult.Rows.Take(sqlLimit).ToList() : sqlResult.Rows;
                return new BucketRead(
                    BuildBucketsFromPlannedSqlResult(plannedRows, groupByColumns, resolvedAggregates, planned.CountColumnAlias, query.TimeBuckets, planned.BucketKeyShapes),
                    sourceTruncated);
            }

            // Aggregating a cut raw row set would yield wrong counts and sums; fail closed like the other in-memory paths.
            if (sqlResult.Truncated)
            {
                throw new AggregationRowCapExceededException();
            }

            // the governed statement applied the row policy of this decision
            var filteredRows = FilterRowsByWhere(sqlResult.Rows.ToList(), query.Where, metadata);
            return new BucketRead(BuildBucketsFromRows(filteredRows, groupByColumns, resolvedAggregates, metadata, query.TimeBuckets));
        }

        throw new GatewayNotImplementedException("No SQL execution service or data source executor is configured to execute aggregation queries.");
    }

    /// <summary>
    /// The decision a planned read may reuse: only a pre-evaluated decision of the caller (semantic layer) with PDP provenance, for exactly
    /// the read table and evaluated for the caller (never as a product definer); otherwise null and the rewriter decides itself.
    /// </summary>
    private static IReadOnlyDictionary<TableIdentifier, TableAccessDecision>? PlannedDecisionOf(AggregationQuery query, TableAccessDecision decision) =>
        query.PreEvaluatedDecision is { EvaluatedByPdp: true, EvaluatedAsProductDefiner: false } pre &&
        ReferenceEquals(pre, decision) &&
        pre.Table == query.Table
            ? new Dictionary<TableIdentifier, TableAccessDecision> { [query.Table] = pre }
            : null;

    private static TableFilterClause? EnsureTrinoCapableFilter(TableFilterClause? where, TableMetadata metadata)
    {
        if (where == null)
        {
            return null;
        }

        if (where.TrinoSqlFactory != null)
        {
            return where;
        }

        return where with
        {
            TrinoSqlFactory = _ => where.SqlPredicate
        };
    }

    private static List<IReadOnlyDictionary<string, object?>> FilterRowsByWhere(
        List<IReadOnlyDictionary<string, object?>> rows,
        TableFilterClause? where,
        TableMetadata metadata)
    {
        if (where == null || string.IsNullOrWhiteSpace(where.SqlPredicate) || rows.Count == 0)
        {
            return rows;
        }

        return InMemoryRowFilterEvaluator.FilterRows(rows, where.SqlPredicate, metadata, where.Parameters);
    }
}
