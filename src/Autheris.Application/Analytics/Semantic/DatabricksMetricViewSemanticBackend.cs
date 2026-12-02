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
        if (_sqlService is null || plan.Joins.Count > 0)
        {
            return false;
        }

        if (!plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var table) ||
            table.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return false;
        }

        // Every required measure must map to a declared measure column on this metric view.
        foreach (var rm in plan.RequiredMeasures.Values)
        {
            var colName = ResolveMeasureColumnName(rm.Measure, table);
            var col = table.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, colName, StringComparison.OrdinalIgnoreCase));
            if (col is null || col.Role != MetricViewColumnRole.Measure)
            {
                return false;
            }
        }

        return true;
    }

    public async Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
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

        var table = plan.ResolvedTables[plan.AnchorModel.Name];
        var effectiveMinGroup = plan.ResolvedMinGroupSize ?? await SemanticGroupSizePolicy
            .ResolveAsync(plan, tenantId, _analyticsOptions, _protectionProvider, _logger, ct)
            .ConfigureAwait(false);
        int effectiveMinGroupSize = effectiveMinGroup.Value;
        string? countMeasureCol = effectiveMinGroupSize > 1 ? ResolveEligibleCountMeasure(plan, table) : null;

        var sql = BuildMetricViewSql(plan, table, countMeasureCol);

        var mergedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (plan.Parameters is not null)
        {
            foreach (var (k, v) in plan.Parameters)
            {
                mergedParams[k] = v;
            }
        }

        if (plan.Where?.Parameters is not null)
        {
            foreach (var (k, v) in plan.Where.Parameters)
            {
                mergedParams[k] = v;
            }
        }

        var sqlRequest = new GovernedSqlQueryRequest(
            Sql: sql,
            Parameters: mergedParams.Count > 0 ? mergedParams : null,
            DataSourceName: table.Identifier.Domain,
            Transport: SqlTransports.WebSql,
            PlannedTableRead: true)
        {
            PlannedTableDecisions = SemanticGroupSizePolicy.BuildPlannedTableDecisions(plan),
            PlannedMinGroupSize = effectiveMinGroupSize
        };

        var sqlResult = await _sqlService.ExecuteQueryBufferedAsync(sqlRequest, principal, tenantId, ct).ConfigureAwait(false);

        var matchingMeasureCountAlias = ResolveMatchingMeasureAlias(plan, table);
        var groups = new List<AggregationGroupRow>(sqlResult.Rows.Count);
        int suppressedGroups = 0;
        long suppressedRows = 0;

        foreach (var row in sqlResult.Rows)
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

            if (effectiveMinGroupSize > 1 && hasCount && groupCount < effectiveMinGroupSize)
            {
                suppressedGroups++;
                suppressedRows += groupCount;
                continue;
            }

            var key = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var dim in plan.GroupByDimensions)
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                if (row.TryGetValue(dim, out var v) || row.TryGetValue(leaf, out v))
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

            groups.Add(new AggregationGroupRow(key, Count: groupCount, aggs));
        }

        bool exposedSuppressedCounts = _analyticsOptions.Privacy.ExposeSuppressedGroupsCount;
        var metadata = new AggregationMetadata(
            MinimumGroupSize: effectiveMinGroupSize,
            Strategy: SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan),
            Suppressed: suppressedGroups > 0,
            SuppressedGroupsCount: exposedSuppressedCounts ? suppressedGroups : 0,
            SuppressedRowsCount: exposedSuppressedCounts ? suppressedRows : 0,
            MergedIntoOther: false,
            Truncated: false,
            MinimumGroupSizeSource: effectiveMinGroup.Source);

        return new SemanticBackendResult(groups, Totals: null, metadata, BackendName, EnforcementMode);
    }

    internal static string BuildMetricViewSql(SemanticQueryPlan plan, TableMetadata table, string? countMeasureCol = null)
    {
        var sb = new StringBuilder();
        sb.Append("SELECT ");

        var selectParts = new List<string>();
        var groupByCols = new List<string>();

        foreach (var dim in plan.GroupByDimensions)
        {
            string physCol;
            string? grain = null;
            if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, [plan.AnchorModel], out var timeRef) && timeRef is not null)
            {
                var timeDim = timeRef.IsMetricTime
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(plan.AnchorModel)
                    : plan.AnchorModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                physCol = timeDim?.ColumnExpr ?? SqlEngineSemanticBackend.ResolveDimensionColumnExpr(plan.AnchorModel, timeRef.BaseDimensionName);
                grain = timeRef.Grain ?? timeDim?.TimeGranularity ?? plan.TimeGranularity;
            }
            else
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(plan.AnchorModel, leaf);
            }

            var quotedCol = SemanticSqlColumnQualifier.FormatColumnExpression(null, physCol);
            var alias = QuoteIdentifier(dim);
            if (!string.IsNullOrWhiteSpace(grain) && SemanticTimeGrainHelper.IsStandardGranularity(grain))
            {
                var truncExpr = $"DATE_TRUNC('{SemanticTimeGrainHelper.NormalizeGranularity(grain)}', {quotedCol})";
                selectParts.Add($"{truncExpr} AS {alias}");
                groupByCols.Add(truncExpr);
            }
            else
            {
                selectParts.Add(string.Equals(physCol, dim, StringComparison.OrdinalIgnoreCase) && SemanticSqlColumnQualifier.IsPlainIdentifier(physCol)
                    ? quotedCol
                    : $"{quotedCol} AS {alias}");
                groupByCols.Add(quotedCol);
            }
        }

        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            var measureCol = ResolveMeasureColumnName(rm.Measure, table);
            selectParts.Add($"MEASURE({QuoteIdentifier(measureCol)}) AS {QuoteIdentifier(measureName)}");
        }

        if (!string.IsNullOrWhiteSpace(countMeasureCol))
        {
            selectParts.Add($"MEASURE({QuoteIdentifier(countMeasureCol)}) AS {QuoteIdentifier(InternalGroupCountAlias)}");
        }

        sb.Append(string.Join(", ", selectParts));
        sb.Append(" FROM ");
        sb.Append(FormatTableIdentifier(table.Identifier));

        if (plan.Where is not null && !string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            sb.Append(" WHERE ");
            sb.Append(plan.Where.SqlPredicate);
        }

        if (groupByCols.Count > 0)
        {
            sb.Append(" GROUP BY ");
            sb.Append(string.Join(", ", groupByCols));
        }

        if (plan.Limit is > 0)
        {
            sb.Append(" LIMIT ");
            sb.Append(plan.Limit.Value);
        }

        return sb.ToString();
    }

    private static string? ResolveEligibleCountMeasure(SemanticQueryPlan plan, TableMetadata table)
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

        if (plan.TableDecisions.TryGetValue(plan.AnchorModel.Name, out var decision) &&
            decision.GetEffectiveColumnAccess(col.ColumnName, table) != ColumnAccessLevel.Clear)
        {
            return null;
        }

        return col.ColumnName;
    }

    private static string? ResolveMatchingMeasureAlias(SemanticQueryPlan plan, TableMetadata table)
    {
        var countColName = table.Table.MetricViewCountMeasure;
        if (string.IsNullOrWhiteSpace(countColName))
        {
            return null;
        }

        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            if (string.Equals(ResolveMeasureColumnName(rm.Measure, table), countColName, StringComparison.OrdinalIgnoreCase))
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
