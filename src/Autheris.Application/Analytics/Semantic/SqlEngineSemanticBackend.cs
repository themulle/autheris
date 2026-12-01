namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Semantic query backend evaluated by the Autheris governed SQL and aggregation engine.
/// Supports single-model aggregations, cross-model star-schema entity joins, and multi-fact grain-aligned merges
/// (including heterogeneous backends where one model lives on SQL and another on a Databricks metric view).
/// </summary>
public sealed class SqlEngineSemanticBackend : ISemanticQueryBackend
{
    private const string InternalGroupCountAlias = "__autheris_group_count";

    private readonly IGovernedAggregationService _aggregationService;
    private readonly IGovernedSqlExecutionService? _sqlService;
    private readonly IReadOnlyList<ISemanticQueryBackend> _delegateBackends;
    private readonly AnalyticsOptions _analyticsOptions;

    public SqlEngineSemanticBackend(
        IGovernedAggregationService aggregationService,
        IGovernedSqlExecutionService? sqlService = null,
        IEnumerable<ISemanticQueryBackend>? delegateBackends = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null)
    {
        _aggregationService = aggregationService ?? throw new ArgumentNullException(nameof(aggregationService));
        _sqlService = sqlService;
        _delegateBackends = delegateBackends?
            .Where(b => b is not SqlEngineSemanticBackend)
            .OrderByDescending(b => b.Priority)
            .ToList() ?? [];
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
    }

    public string BackendName => SemanticBackendKind.SqlEngine;

    public string EnforcementMode => SemanticEnforcementMode.AutherisGateway;

    public int Priority => 10;

    public bool CanHandle(SemanticQueryPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        return plan.ResolvedTables.Count > 0;
    }

    public async Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        SemanticQueryPlan plan,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(plan);

        // Single-model SQL path: delegate directly to IGovernedAggregationService.
        if (plan.Joins.Count == 0 && plan.InvolvedModels.Count <= 1)
        {
            return await ExecuteSingleModelAggregationAsync(principal, plan, ct).ConfigureAwait(false);
        }

        // Check how many distinct semantic models own the required measures.
        var measureOwnerGroups = plan.RequiredMeasures.Values
            .GroupBy(rm => rm.Model.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Multi-fact path: measures come from 2+ distinct semantic models -> evaluate per fact model at the requested grain and merge!
        if (measureOwnerGroups.Count > 1)
        {
            return await ExecuteMultiFactMergeAsync(principal, tenantId, plan, measureOwnerGroups, ct).ConfigureAwait(false);
        }

        // Star-schema path: 1 fact model + N dimension models joined via entity relationships.
        return await ExecuteStarSchemaJoinAsync(principal, tenantId, plan, ct).ConfigureAwait(false);
    }

    private async Task<SemanticBackendResult> ExecuteSingleModelAggregationAsync(
        ClaimsPrincipal principal,
        SemanticQueryPlan plan,
        CancellationToken ct)
    {
        var table = plan.ResolvedTables[plan.AnchorModel.Name];
        var decision = plan.TableDecisions.TryGetValue(plan.AnchorModel.Name, out var dec) ? dec : null;

        var aggregateSelections = new List<AggregateSelection>();
        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            var aggFunc = ParseAggregateFunction(rm.Measure.Aggregation);
            var targetCol = ResolveMeasureColumn(rm.Measure, aggFunc, table);
            aggregateSelections.Add(new AggregateSelection(aggFunc, targetCol, measureName));
        }

        foreach (var metric in plan.RequestedMetrics)
        {
            if (IsSimpleOrCumulative(metric.Type) && metric.Measures.Count == 1)
            {
                var mName = metric.Measures[0];
                if (plan.RequiredMeasures.TryGetValue(mName, out var rm) &&
                    !aggregateSelections.Any(a => string.Equals(a.EffectiveAlias, metric.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    var aggFunc = ParseAggregateFunction(rm.Measure.Aggregation);
                    var targetCol = ResolveMeasureColumn(rm.Measure, aggFunc, table);
                    aggregateSelections.Add(new AggregateSelection(aggFunc, targetCol, metric.Name));
                }
            }
        }

        var aggQuery = new AggregationQuery(
            Table: table.Identifier,
            GroupBy: plan.GroupByDimensions.Count > 0 ? plan.GroupByDimensions : null,
            Aggregates: aggregateSelections,
            Where: plan.Where,
            OrderBy: plan.OrderBy,
            Limit: plan.Limit,
            MinGroupSizeOverride: plan.MinGroupSizeOverride,
            SmallGroupStrategyOverride: plan.SmallGroupStrategyOverride,
            Transport: "SemanticMetrics",
            BypassTableConsent: plan.HasMetricScopedConsent,
            PreEvaluatedDecision: decision);

        var aggResult = await _aggregationService.ExecuteAggregationAsync(principal, aggQuery, ct).ConfigureAwait(false);
        return new SemanticBackendResult(aggResult.Groups, aggResult.Totals, aggResult.Metadata, BackendName, EnforcementMode);
    }

    private async Task<SemanticBackendResult> ExecuteStarSchemaJoinAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        SemanticQueryPlan plan,
        CancellationToken ct)
    {
        if (_sqlService is null)
        {
            throw new InvalidOperationException("Governed SQL execution service is required to execute cross-model semantic entity joins.");
        }

        var sql = BuildJoinedAggregationSql(plan);
        var mergedParams = MergeParameters(plan.Parameters, plan.Where?.Parameters);
        var anchorTable = plan.ResolvedTables[plan.AnchorModel.Name];

        var sqlRequest = new GovernedSqlQueryRequest(
            Sql: sql,
            Parameters: mergedParams.Count > 0 ? mergedParams : null,
            DataSourceName: anchorTable.Identifier.Domain,
            Transport: SqlTransports.WebSql,
            PlannedTableRead: true);

        var sqlResult = await _sqlService.ExecuteQueryBufferedAsync(sqlRequest, principal, tenantId, ct).ConfigureAwait(false);

        int effectiveMinGroupSize = ResolveEffectiveMinGroupSize(plan);
        var keptGroups = new List<AggregationGroupRow>(sqlResult.Rows.Count);
        int suppressedGroups = 0;
        long suppressedRows = 0;

        foreach (var row in sqlResult.Rows)
        {
            long groupCount = row.TryGetValue(InternalGroupCountAlias, out var cntObj) && cntObj is not null
                ? Convert.ToInt64(cntObj, CultureInfo.InvariantCulture)
                : 0L;

            if (effectiveMinGroupSize > 1 && groupCount < effectiveMinGroupSize)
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

            keptGroups.Add(new AggregationGroupRow(key, groupCount, aggs));
        }

        var metadata = new AggregationMetadata(
            MinimumGroupSize: effectiveMinGroupSize,
            Strategy: plan.SmallGroupStrategyOverride ?? SmallGroupStrategy.Suppress,
            Suppressed: suppressedGroups > 0,
            SuppressedGroupsCount: suppressedGroups,
            SuppressedRowsCount: suppressedRows,
            MergedIntoOther: false,
            Truncated: false,
            MinimumGroupSizeSource: plan.MinGroupSizeOverride.HasValue ? MinGroupSizeSource.Request : MinGroupSizeSource.Default);

        return new SemanticBackendResult(keptGroups, Totals: null, metadata, BackendName, EnforcementMode);
    }

    private async Task<SemanticBackendResult> ExecuteMultiFactMergeAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        SemanticQueryPlan plan,
        List<IGrouping<string, ResolvedSemanticMeasure>> measureOwnerGroups,
        CancellationToken ct)
    {
        var mergedByKey = new Dictionary<string, (Dictionary<string, object?> Key, Dictionary<string, object?> Aggregates, long RowCount)>(StringComparer.Ordinal);
        int maxMinGroupSize = 0;
        bool anySuppressed = false;
        int totalSuppressedGroups = 0;
        long totalSuppressedRows = 0;
        var usedBackends = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var group in measureOwnerGroups)
        {
            var factModel = group.First().Model;
            var factMeasures = group.ToDictionary(rm => rm.Measure.Name, rm => rm, StringComparer.OrdinalIgnoreCase);

            // Keep only joins needed to reach dimension models from this fact model.
            var neededDimModels = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { factModel.Name };
            var subDimToModel = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var subJoins = new List<SemanticModelJoin>();

            foreach (var dim in plan.GroupByDimensions)
            {
                var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                if (HasDimensionOrEntity(factModel, leaf))
                {
                    subDimToModel[leaf] = factModel.Name;
                    continue;
                }

                // Prefer a dimension model joined directly from this fact model (e.g. orders -> customers for 'region').
                var directJoin = plan.Joins.FirstOrDefault(j =>
                    (string.Equals(j.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase) &&
                     plan.InvolvedModels.Any(m => string.Equals(m.Name, j.RightModel, StringComparison.OrdinalIgnoreCase) && HasDimensionOrEntity(m, leaf))) ||
                    (string.Equals(j.RightModel, factModel.Name, StringComparison.OrdinalIgnoreCase) &&
                     plan.InvolvedModels.Any(m => string.Equals(m.Name, j.LeftModel, StringComparison.OrdinalIgnoreCase) && HasDimensionOrEntity(m, leaf))));

                if (directJoin is not null)
                {
                    var otherModel = string.Equals(directJoin.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase)
                        ? directJoin.RightModel
                        : directJoin.LeftModel;
                    var orientedJoin = string.Equals(directJoin.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase)
                        ? directJoin
                        : new SemanticModelJoin(factModel.Name, otherModel, directJoin.EntityName, directJoin.RightColumn, directJoin.LeftColumn, "LEFT");
                    neededDimModels.Add(otherModel);
                    subDimToModel[leaf] = otherModel;
                    if (!subJoins.Any(j => string.Equals(j.LeftModel, orientedJoin.LeftModel, StringComparison.OrdinalIgnoreCase) &&
                                           string.Equals(j.RightModel, orientedJoin.RightModel, StringComparison.OrdinalIgnoreCase)))
                    {
                        subJoins.Add(orientedJoin);
                    }
                }
                else if (plan.DimensionToModel.TryGetValue(leaf, out var dimModel))
                {
                    neededDimModels.Add(dimModel);
                    subDimToModel[leaf] = dimModel;
                }
            }

            if (subJoins.Count == 0 && neededDimModels.Count > 1)
            {
                subJoins = plan.Joins
                    .Where(j => neededDimModels.Contains(j.LeftModel) && neededDimModels.Contains(j.RightModel))
                    .ToList();
            }

            var subModels = plan.InvolvedModels
                .Where(m => neededDimModels.Contains(m.Name))
                .ToList();
            var subTables = plan.ResolvedTables
                .Where(kv => neededDimModels.Contains(kv.Key))
                .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);

            var subPlan = plan with
            {
                AnchorModel = factModel,
                InvolvedModels = subModels,
                ResolvedTables = subTables,
                Joins = subJoins,
                RequiredMeasures = factMeasures,
                DimensionToModel = subDimToModel,
                OrderBy = null,
                Limit = null
            };

            // Dispatch to highest-priority delegate backend (e.g., Databricks metric view) if it can handle this fact model.
            var delegateBackend = _delegateBackends.FirstOrDefault(b => b.CanHandle(subPlan));
            SemanticBackendResult subResult = delegateBackend is not null
                ? await delegateBackend.ExecuteAsync(principal, tenantId, subPlan, ct).ConfigureAwait(false)
                : subPlan.Joins.Count == 0
                    ? await ExecuteSingleModelAggregationAsync(principal, subPlan, ct).ConfigureAwait(false)
                    : await ExecuteStarSchemaJoinAsync(principal, tenantId, subPlan, ct).ConfigureAwait(false);

            usedBackends.Add(subResult.BackendName);
            maxMinGroupSize = Math.Max(maxMinGroupSize, subResult.Metadata.MinimumGroupSize);
            anySuppressed |= subResult.Metadata.Suppressed;
            totalSuppressedGroups += subResult.Metadata.SuppressedGroupsCount;
            totalSuppressedRows += subResult.Metadata.SuppressedRowsCount;

            foreach (var row in subResult.Groups)
            {
                var groupKeyStr = BuildGroupKeyString(row.GroupKey, plan.GroupByDimensions);
                if (!mergedByKey.TryGetValue(groupKeyStr, out var existing))
                {
                    var keyCopy = new Dictionary<string, object?>(row.GroupKey, StringComparer.OrdinalIgnoreCase);
                    var aggCopy = new Dictionary<string, object?>(row.Aggregates, StringComparer.OrdinalIgnoreCase);
                    mergedByKey[groupKeyStr] = (keyCopy, aggCopy, row.Count);
                }
                else
                {
                    foreach (var (k, v) in row.Aggregates)
                    {
                        existing.Aggregates[k] = v;
                    }

                    mergedByKey[groupKeyStr] = (existing.Key, existing.Aggregates, Math.Max(existing.RowCount, row.Count));
                }
            }
        }

        var mergedGroups = mergedByKey.Values
            .Select(entry => new AggregationGroupRow(entry.Key, entry.RowCount, entry.Aggregates))
            .ToList();

        var metadata = new AggregationMetadata(
            MinimumGroupSize: maxMinGroupSize,
            Strategy: plan.SmallGroupStrategyOverride ?? SmallGroupStrategy.Suppress,
            Suppressed: anySuppressed,
            SuppressedGroupsCount: totalSuppressedGroups,
            SuppressedRowsCount: totalSuppressedRows,
            MergedIntoOther: false,
            Truncated: false,
            MinimumGroupSizeSource: MinGroupSizeSource.Catalog);

        var reportedBackend = usedBackends.Count == 1 ? usedBackends.First() : SemanticBackendKind.SqlEngine;
        var reportedEnforcement = usedBackends.Contains(SemanticBackendKind.DatabricksMetricView)
            ? SemanticEnforcementMode.Hybrid
            : SemanticEnforcementMode.AutherisGateway;

        return new SemanticBackendResult(mergedGroups, Totals: null, metadata, reportedBackend, reportedEnforcement);
    }

    internal static string BuildJoinedAggregationSql(SemanticQueryPlan plan)
    {
        // Assign deterministic short aliases m0, m1, ... to each involved model.
        var modelAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < plan.InvolvedModels.Count; i++)
        {
            modelAliases[plan.InvolvedModels[i].Name] = $"m{i}";
        }

        var sb = new StringBuilder();
        sb.Append("SELECT ");

        var selectParts = new List<string>();
        var groupByParts = new List<string>();

        foreach (var dim in plan.GroupByDimensions)
        {
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
            var ownerModel = plan.DimensionToModel.TryGetValue(leaf, out var om) && modelAliases.ContainsKey(om)
                ? om
                : plan.AnchorModel.Name;
            var alias = modelAliases[ownerModel];
            var colExpr = $"{alias}.{QuoteIdentifier(leaf)}";
            selectParts.Add($"{colExpr} AS {QuoteIdentifier(dim)}");
            groupByParts.Add(colExpr);
        }

        foreach (var (measureName, rm) in plan.RequiredMeasures)
        {
            var alias = modelAliases[rm.Model.Name];
            var table = plan.ResolvedTables[rm.Model.Name];
            var aggFunc = ParseAggregateFunction(rm.Measure.Aggregation);
            var colName = ResolveMeasureColumn(rm.Measure, aggFunc, table);
            var aggExpr = BuildAggregateSqlExpression(aggFunc, alias, colName);
            selectParts.Add($"{aggExpr} AS {QuoteIdentifier(measureName)}");
        }

        selectParts.Add($"COUNT(*) AS {QuoteIdentifier(InternalGroupCountAlias)}");

        sb.Append(string.Join(", ", selectParts));
        sb.Append(" FROM ");
        sb.Append(FormatTableIdentifier(plan.ResolvedTables[plan.AnchorModel.Name].Identifier));
        sb.Append(' ');
        sb.Append(modelAliases[plan.AnchorModel.Name]);

        foreach (var join in plan.Joins)
        {
            var leftAlias = modelAliases[join.LeftModel];
            var rightAlias = modelAliases[join.RightModel];
            var rightTable = plan.ResolvedTables[join.RightModel];
            sb.Append(' ');
            sb.Append(join.JoinType);
            sb.Append(" JOIN ");
            sb.Append(FormatTableIdentifier(rightTable.Identifier));
            sb.Append(' ');
            sb.Append(rightAlias);
            sb.Append(" ON ");
            sb.Append(leftAlias);
            sb.Append('.');
            sb.Append(QuoteIdentifier(join.LeftColumn));
            sb.Append(" = ");
            sb.Append(rightAlias);
            sb.Append('.');
            sb.Append(QuoteIdentifier(join.RightColumn));
        }

        if (plan.Where is not null && !string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            sb.Append(" WHERE ");
            sb.Append(QualifyWhereColumns(plan.Where.SqlPredicate, plan, modelAliases));
        }

        if (groupByParts.Count > 0)
        {
            sb.Append(" GROUP BY ");
            sb.Append(string.Join(", ", groupByParts));
        }

        if (plan.Limit is > 0)
        {
            sb.Append(" LIMIT ");
            sb.Append(plan.Limit.Value);
        }

        return sb.ToString();
    }

    private static string QualifyWhereColumns(
        string predicate,
        SemanticQueryPlan plan,
        Dictionary<string, string> modelAliases)
    {
        var result = predicate;
        // Qualify unqualified dimension names so joined tables never produce ambiguous column references.
        foreach (var (dimName, ownerModel) in plan.DimensionToModel.OrderByDescending(kv => kv.Key.Length))
        {
            if (!modelAliases.TryGetValue(ownerModel, out var alias))
            {
                continue;
            }

            result = System.Text.RegularExpressions.Regex.Replace(
                result,
                $@"(?<![\w.@""`])\b{System.Text.RegularExpressions.Regex.Escape(dimName)}\b(?!\s*\()",
                $"{alias}.{QuoteIdentifier(dimName)}",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase,
                TimeSpan.FromMilliseconds(100));
        }

        return result;
    }

    private static string BuildAggregateSqlExpression(AggregateFunction func, string tableAlias, string? colName)
    {
        if (func == AggregateFunction.Count && string.IsNullOrWhiteSpace(colName))
        {
            return "COUNT(*)";
        }

        var qualified = $"{tableAlias}.{QuoteIdentifier(colName!)}";
        return func switch
        {
            AggregateFunction.Sum => $"SUM({qualified})",
            AggregateFunction.Count => $"COUNT({qualified})",
            AggregateFunction.Avg => $"AVG({qualified})",
            AggregateFunction.Min => $"MIN({qualified})",
            AggregateFunction.Max => $"MAX({qualified})",
            AggregateFunction.CountDistinct => $"COUNT(DISTINCT {qualified})",
            _ => $"SUM({qualified})"
        };
    }

    private int ResolveEffectiveMinGroupSize(SemanticQueryPlan plan)
    {
        int floor = _analyticsOptions.Privacy.DefaultMinGroupSize;
        if (plan.MinGroupSizeOverride is { } ov && ov > floor)
        {
            floor = ov;
        }

        foreach (var table in plan.ResolvedTables.Values)
        {
            if (table.Table.MinGroupSize is { } tMin && tMin > floor)
            {
                floor = tMin;
            }
        }

        return floor;
    }

    private static bool HasDimensionOrEntity(DbtSemanticModel model, string name) =>
        model.Dimensions.Any(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)) ||
        model.Entities.Any(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));

    private static string BuildGroupKeyString(IReadOnlyDictionary<string, object?> key, IReadOnlyList<string> dims)
    {
        if (dims.Count == 0)
        {
            return "__all__";
        }

        return string.Join("\u001f", dims.Select(d =>
            key.TryGetValue(d, out var v) && v is not null ? Convert.ToString(v, CultureInfo.InvariantCulture) : "\0"));
    }

    private static Dictionary<string, object?> MergeParameters(
        IReadOnlyDictionary<string, object?>? primary,
        IReadOnlyDictionary<string, object?>? secondary)
    {
        var merged = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (primary is not null)
        {
            foreach (var (k, v) in primary) merged[k] = v;
        }

        if (secondary is not null)
        {
            foreach (var (k, v) in secondary) merged[k] = v;
        }

        return merged;
    }

    private static AggregateFunction ParseAggregateFunction(string? agg) =>
        (agg ?? "sum").Trim().ToLowerInvariant() switch
        {
            "sum" => AggregateFunction.Sum,
            "count" => AggregateFunction.Count,
            "avg" or "average" => AggregateFunction.Avg,
            "min" => AggregateFunction.Min,
            "max" => AggregateFunction.Max,
            "count_distinct" or "countdistinct" => AggregateFunction.CountDistinct,
            _ => throw new ArgumentException($"Unsupported measure aggregation function '{agg}'.", nameof(agg))
        };

    private static string? ResolveMeasureColumn(DbtMeasure measure, AggregateFunction aggFunc, TableMetadata metadata)
    {
        if (!string.IsNullOrWhiteSpace(measure.Expr))
        {
            var expr = measure.Expr.Trim();
            if (expr is "1" or "*")
            {
                return aggFunc == AggregateFunction.Count ? null : expr;
            }

            return expr;
        }

        if (metadata.HasColumn(measure.Name))
        {
            return measure.Name;
        }

        return aggFunc == AggregateFunction.Count ? null : measure.Name;
    }

    private static bool IsSimpleOrCumulative(string? type) =>
        string.IsNullOrWhiteSpace(type) ||
        string.Equals(type, "simple", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "cumulative", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "conversion", StringComparison.OrdinalIgnoreCase);

    private static string FormatTableIdentifier(TableIdentifier id) =>
        $"{QuoteIdentifier(id.Domain)}.{QuoteIdentifier(id.Schema)}.{QuoteIdentifier(id.TableName)}";

    private static string QuoteIdentifier(string name) =>
        "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
}
