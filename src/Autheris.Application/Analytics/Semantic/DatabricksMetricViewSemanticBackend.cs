namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Semantic query backend that pushes measure evaluation down to Databricks Metric Views using <c>MEASURE()</c>
/// over <see cref="IGovernedSqlExecutionService"/>, preserving metric-view statement guards, minimum group size,
/// RLS, masking, and audit logging.
/// </summary>
public sealed class DatabricksMetricViewSemanticBackend : ISemanticQueryBackend
{
    private const string InternalGroupCountAlias = "__autheris_group_count";

    private readonly IGovernedSqlExecutionService? _sqlService;
    private readonly AnalyticsOptions _analyticsOptions;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly ILogger<DatabricksMetricViewSemanticBackend>? _logger;

    public DatabricksMetricViewSemanticBackend(
        IGovernedSqlExecutionService? sqlService = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        ILogger<DatabricksMetricViewSemanticBackend>? logger = null)
    {
        _sqlService = sqlService;
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
        _protectionProvider = protectionProvider;
        _logger = logger;
    }

    public string BackendName => SemanticBackendKind.DatabricksMetricView;

    public string EnforcementMode => SemanticEnforcementMode.Hybrid;

    public int Priority => 100;

    public bool CanHandle(SemanticQueryPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (_sqlService is null)
        {
            return false;
        }

        return MetricViewRoutingPlanner.TrySelectCandidate(
            plan,
            _analyticsOptions.Privacy.DefaultMinGroupSize,
            out _);
    }

    public async Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        SemanticQueryPlan plan,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(plan);

        if (_sqlService is null)
        {
            throw new InvalidOperationException("Governed SQL execution service is required for Databricks metric view pushdown.");
        }

        SemanticGroupSizePolicy.ValidatePlanColumns(plan, ResolveMeasureColumn, ParseAggregateFunction);

        if (!MetricViewRoutingPlanner.TrySelectCandidate(
                plan,
                _analyticsOptions.Privacy.DefaultMinGroupSize,
                out var mapping) ||
            mapping is null)
        {
            throw new InvalidOperationException("The semantic query plan is not eligible for Databricks metric view pushdown.");
        }

        var table = mapping.Table;
        var effectiveMinGroup = plan.ResolvedMinGroupSize ?? await SemanticGroupSizePolicy
            .ResolveAsync(plan, _analyticsOptions, _protectionProvider, _logger, table, ct)
            .ConfigureAwait(false);
        EnforceExtremeAggregateRule(plan, effectiveMinGroup.Value, SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan));
        // The statement on the view keeps the minimum of the view itself, also for a caller whose access to the tables behind it lowers the one of
        // the plan. The groups are split at the same size here, or the source would drop small groups that nobody accounts for.
        if (!(mapping.CallerHasRowReadEquivalent && effectiveMinGroup.Value == 1))
        {
            var viewMinGroupSize = await MetricViewMinGroupSize.ResolveAsync(table, _analyticsOptions, _protectionProvider, _logger, ct).ConfigureAwait(false);
            effectiveMinGroup = effectiveMinGroup with { Value = Math.Max(effectiveMinGroup.Value, viewMinGroupSize) };
        }

        int effectiveMinGroupSize = effectiveMinGroup.Value;
        // Also without a minimum group size: the answer states the number of rows of every group.
        string? countMeasureCol = ResolveEligibleCountMeasure(plan, table, mapping.Decision);
        if (!mapping.IsDirectBackingView && effectiveMinGroupSize > 1 && string.IsNullOrWhiteSpace(countMeasureCol))
        {
            throw new InvalidOperationException(
                $"Databricks metric view '{table.Identifier}' cannot enforce minimum group size {effectiveMinGroupSize} without an eligible count measure.");
        }

        int maxGroups = GovernedAggregationService.ResolveMaxGroupsCap(_analyticsOptions);
        var sql = BuildMetricViewSql(plan, mapping, countMeasureCol, maxGroups);

        var (clientParams, gatewayParams) = SqlEngineSemanticBackend.SplitPlanParameters(plan.Parameters, plan.Where?.Parameters);

        var sqlRequest = new GovernedSqlQueryRequest(
            Sql: sql,
            Parameters: clientParams,
            DataSourceName: table.Identifier.Domain,
            Transport: SqlTransports.WebSql,
            PlannedTableRead: true)
        {
            GatewayParameters = gatewayParams,
            PlannedTableDecisions = SemanticGroupSizePolicy.BuildPlannedTableDecisions(plan, table, mapping.Decision),
            PlannedMinGroupSize = effectiveMinGroupSize,
            // The small groups are split off below, together with a complementary group: a read that drops them would hide that there are any.
            PlannedSmallGroupsReturned = !string.IsNullOrWhiteSpace(countMeasureCol),
            PlannedMetricViewRowReadEquivalent = mapping.CallerHasRowReadEquivalent && effectiveMinGroupSize == 1
        };

        var sqlResult = await _sqlService.ExecuteQueryBufferedAsync(sqlRequest, principal, ct).ConfigureAwait(false);
        bool sourceTruncated = sqlResult.Truncated || sqlResult.Rows.Count > maxGroups;
        var boundedRows = sqlResult.Rows.Count > maxGroups ? sqlResult.Rows.Take(maxGroups).ToList() : sqlResult.Rows;

        var matchingMeasureCountAlias = ResolveMatchingMeasureAlias(mapping, table);
        var dimBindingByName = mapping.Dimensions.ToDictionary(d => d.RequestedDimension, StringComparer.OrdinalIgnoreCase);
        var builtGroups = new List<AggregationGroupRow>(boundedRows.Count);
        var belowMinimum = new HashSet<AggregationGroupRow>(ReferenceEqualityComparer.Instance);

        foreach (var row in boundedRows)
        {
            long groupCount = 0;
            bool hasCount = false;
            if (TryReadGroupCount(row, InternalGroupCountAlias, out var internalCount))
            {
                groupCount = internalCount;
                hasCount = true;
            }
            else if (matchingMeasureCountAlias is not null && TryReadGroupCount(row, matchingMeasureCountAlias, out var measureCount))
            {
                groupCount = measureCount;
                hasCount = true;
            }

            bool countExpected = effectiveMinGroupSize > 1 && !string.IsNullOrWhiteSpace(countMeasureCol);
            bool belowMin = effectiveMinGroupSize > 1 && (hasCount || countExpected) && groupCount < effectiveMinGroupSize;

            var key = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var dim in plan.GroupByDimensions)
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                if (row.TryGetValue(dim, out var v) ||
                    row.TryGetValue(leaf, out v) ||
                    (dimBindingByName.TryGetValue(dim, out var binding) && row.TryGetValue(binding.ViewColumnName, out v)))
                {
                    key[dim] = v;
                }
            }

            var aggs = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (measureName, _) in plan.RequiredMeasures)
            {
                if (row.TryGetValue(measureName, out var mv))
                {
                    aggs[measureName] = mv;
                }
            }

            var built = new AggregationGroupRow(key, Count: groupCount, aggs);
            builtGroups.Add(built);
            if (belowMin)
            {
                belowMinimum.Add(built);
            }
        }

        var (groups, suppressedList) = SemanticGroupSizePolicy.SplitSmallGroups(
            builtGroups, belowMinimum.Contains, static g => g.Count, static g => g.GroupKey, grouped: plan.GroupByDimensions.Count > 0 || plan.TimeGranularity is not null);
        int suppressedGroups = suppressedList.Count;
        long suppressedRows = suppressedList.Sum(g => g.Count);

        IReadOnlyList<AggregationGroupRow> finalGroups = groups;
        bool limitTruncated = false;
        if (SemanticPostProcessor.TryMapOrderByToMeasureStage(plan, SqlEngineSemanticBackend.HasCumulativeOrOffsetMetrics(plan), out var mappedOrderBy))
        {
            int? effectiveLimit = plan.Limit is > 0 ? Math.Min(plan.Limit.Value, maxGroups) : null;
            (finalGroups, limitTruncated) = SemanticPostProcessor.ApplyOrderAndLimit(groups, mappedOrderBy, effectiveLimit);
        }

        bool exposedSuppressedCounts = _analyticsOptions.Privacy.ExposeSuppressedGroupsCount;
        var metadata = new AggregationMetadata(
            MinimumGroupSize: effectiveMinGroupSize,
            Strategy: SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan),
            Suppressed: suppressedGroups > 0,
            SuppressedGroupsCount: exposedSuppressedCounts ? suppressedGroups : 0,
            SuppressedRowsCount: exposedSuppressedCounts ? suppressedRows : 0,
            MergedIntoOther: false,
            Truncated: sourceTruncated || limitTruncated,
            MinimumGroupSizeSource: effectiveMinGroup.Source);

        return new SemanticBackendResult(finalGroups, Totals: null, metadata, BackendName, EnforcementMode);
    }

    internal static string BuildMetricViewSql(
        SemanticQueryPlan plan,
        MetricViewQueryMapping mapping,
        string? countMeasureCol = null,
        int? maxGroupsLimit = null)
    {
        var sb = new StringBuilder();
        sb.Append("SELECT ");

        var selectParts = new List<string>();
        var groupByCols = new List<string>();

        foreach (var dim in mapping.Dimensions)
        {
            var quotedCol = QuoteIdentifier(dim.ViewColumnName);
            var alias = QuoteIdentifier(dim.RequestedDimension);
            if (!string.IsNullOrWhiteSpace(dim.EffectiveTimeGrain) && !dim.AlreadyAtRequestedGrain)
            {
                var truncExpr = $"DATE_TRUNC('{dim.EffectiveTimeGrain}', {quotedCol})";
                selectParts.Add($"{truncExpr} AS {alias}");
                groupByCols.Add(truncExpr);
            }
            else
            {
                selectParts.Add(string.Equals(dim.ViewColumnName, dim.RequestedDimension, StringComparison.OrdinalIgnoreCase)
                    ? quotedCol
                    : $"{quotedCol} AS {alias}");
                groupByCols.Add(quotedCol);
            }
        }

        foreach (var (measureName, _) in plan.RequiredMeasures)
        {
            var measureCol = mapping.MeasureToViewColumn[measureName];
            selectParts.Add($"MEASURE({QuoteIdentifier(measureCol)}) AS {QuoteIdentifier(measureName)}");
        }

        if (!string.IsNullOrWhiteSpace(countMeasureCol))
        {
            selectParts.Add($"MEASURE({QuoteIdentifier(countMeasureCol)}) AS {QuoteIdentifier(InternalGroupCountAlias)}");
        }

        sb.Append(string.Join(", ", selectParts));
        sb.Append(" FROM ");
        sb.Append(FormatTableIdentifier(mapping.Table.Identifier));

        if (!string.IsNullOrWhiteSpace(mapping.RewrittenWhereSql))
        {
            sb.Append(" WHERE ");
            sb.Append(mapping.RewrittenWhereSql);
        }

        if (groupByCols.Count > 0)
        {
            sb.Append(" GROUP BY ");
            sb.Append(string.Join(", ", groupByCols));
        }

        var orderByClause = SemanticPostProcessor.BuildSqlOrderByClause(
            plan,
            SqlEngineSemanticBackend.HasCumulativeOrOffsetMetrics(plan),
            QuoteIdentifier);
        if (!string.IsNullOrEmpty(orderByClause))
        {
            sb.Append(" ORDER BY ");
            sb.Append(orderByClause);
        }

        if (maxGroupsLimit is > 0)
        {
            sb.Append(" LIMIT ");
            sb.Append((maxGroupsLimit.Value + 1).ToString(CultureInfo.InvariantCulture));
        }

        return sb.ToString();
    }

    private static string? ResolveEligibleCountMeasure(
        SemanticQueryPlan plan,
        TableMetadata table,
        TableAccessDecision? mvDecision)
    {
        var countColName = table.Table.MetricViewCountMeasure;
        if (string.IsNullOrWhiteSpace(countColName))
        {
            return null;
        }

        var col = table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, countColName, StringComparison.OrdinalIgnoreCase));
        if (col is null || col.DiscoveryHidden || col.Role != MetricViewColumnRole.Measure)
        {
            return null;
        }

        if (mvDecision is not null && mvDecision.GetEffectiveColumnAccess(col.ColumnName, table) != ColumnAccessLevel.Clear)
        {
            return null;
        }

        if (plan.TableDecisions.TryGetValue(plan.AnchorModel.Name, out var decision) &&
            decision.Table == table.Identifier &&
            decision.GetEffectiveColumnAccess(col.ColumnName, table) != ColumnAccessLevel.Clear)
        {
            return null;
        }

        return col.ColumnName;
    }

    private static string? ResolveMatchingMeasureAlias(MetricViewQueryMapping mapping, TableMetadata table)
    {
        var countColName = table.Table.MetricViewCountMeasure;
        if (string.IsNullOrWhiteSpace(countColName))
        {
            return null;
        }

        foreach (var (measureName, viewCol) in mapping.MeasureToViewColumn)
        {
            if (string.Equals(viewCol, countColName, StringComparison.OrdinalIgnoreCase))
            {
                return measureName;
            }
        }

        return null;
    }

    private static bool TryReadGroupCount(IReadOnlyDictionary<string, object?> row, string columnName, out long count)
    {
        if (row.TryGetValue(columnName, out var raw) && raw is not null && raw != DBNull.Value)
        {
            count = Convert.ToInt64(raw, CultureInfo.InvariantCulture);
            return true;
        }

        count = 0;
        return false;
    }

    private static string ResolveMeasureColumnName(DbtMeasure measure, TableMetadata table)
    {
        if (!string.IsNullOrWhiteSpace(measure.Expr) && table.HasColumn(measure.Expr.Trim()))
        {
            return measure.Expr.Trim();
        }

        return measure.Name;
    }

    /// <summary>The rule for MIN, MAX and COUNT DISTINCT with the measure columns of this backend.</summary>
    internal static void EnforceExtremeAggregateRule(SemanticQueryPlan plan, int minGroupSize, SmallGroupStrategy strategy) =>
        SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, minGroupSize, strategy, ResolveMeasureColumn, ParseAggregateFunction);

    /// <summary>The column access and masking checks of this backend's plan, without reading (the plan-only path of the dry run).</summary>
    internal static void ValidatePlanColumnsWithoutReading(SemanticQueryPlan plan) =>
        SemanticGroupSizePolicy.ValidatePlanColumns(plan, ResolveMeasureColumn, ParseAggregateFunction);

    private static string? ResolveMeasureColumn(DbtMeasure measure, AggregateFunction aggFunc, TableMetadata table) =>
        ResolveMeasureColumnName(measure, table);

    private static AggregateFunction ParseAggregateFunction(string? agg) =>
        (agg ?? "sum").Trim().ToLowerInvariant() switch
        {
            "sum" => AggregateFunction.Sum,
            "count" => AggregateFunction.Count,
            "avg" or "average" => AggregateFunction.Avg,
            "min" => AggregateFunction.Min,
            "max" => AggregateFunction.Max,
            "count_distinct" or "countdistinct" => AggregateFunction.CountDistinct,
            _ => AggregateFunction.Sum
        };

    private static string FormatTableIdentifier(TableIdentifier id) =>
        $"{QuoteIdentifier(id.Domain)}.{QuoteIdentifier(id.Schema)}.{QuoteIdentifier(id.TableName)}";

    private static string QuoteIdentifier(string name) =>
        "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
}
