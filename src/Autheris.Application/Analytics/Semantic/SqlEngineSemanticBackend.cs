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
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// Semantic query backend evaluated by the Autheris governed SQL and aggregation engine.
/// Supports single-model aggregations, cross-model star-schema entity joins, and multi-fact grain-aligned merges
/// (including heterogeneous backends where one model lives on SQL and another on a Databricks metric view).
/// </summary>
public sealed partial class SqlEngineSemanticBackend : ISemanticQueryBackend
{
    private const string InternalGroupCountAlias = "__autheris_group_count";

    private readonly IGovernedAggregationService _aggregationService;
    private readonly IGovernedSqlExecutionService? _sqlService;
    private readonly DatabricksMetricViewSemanticBackend? _databricksBackend;
    private readonly AnalyticsOptions _analyticsOptions;
    private readonly IProtectionSnapshotProvider? _protectionProvider;
    private readonly ILogger<SqlEngineSemanticBackend>? _logger;

    public SqlEngineSemanticBackend(
        IGovernedAggregationService aggregationService,
        IGovernedSqlExecutionService? sqlService = null,
        DatabricksMetricViewSemanticBackend? databricksBackend = null,
        IOptions<AnalyticsOptions>? analyticsOptions = null,
        IProtectionSnapshotProvider? protectionProvider = null,
        ILogger<SqlEngineSemanticBackend>? logger = null)
    {
        _aggregationService = aggregationService ?? throw new ArgumentNullException(nameof(aggregationService));
        _sqlService = sqlService;
        _databricksBackend = databricksBackend;
        _analyticsOptions = analyticsOptions?.Value ?? new AnalyticsOptions();
        _protectionProvider = protectionProvider;
        _logger = logger;
    }

    public string BackendName => SemanticBackendKind.SqlEngine;

    public string EnforcementMode => SemanticEnforcementMode.AutherisGateway;

    public int Priority => 10;

    public bool CanHandle(SemanticQueryPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (string.Equals(plan.PreferredBackend, SemanticBackendKind.DatabricksMetricView, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return plan.ResolvedTables.Count > 0;
    }

    public async Task<SemanticBackendResult> ExecuteAsync(
        ClaimsPrincipal principal,
        SemanticQueryPlan plan,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(plan);

        var resolvedMinGroup = await SemanticGroupSizePolicy
            .ResolveAsync(plan, _analyticsOptions, _protectionProvider, _logger, ct)
            .ConfigureAwait(false);
        plan = plan with { ResolvedMinGroupSize = resolvedMinGroup };

        // Single-model SQL path: delegate directly to IGovernedAggregationService unless a dimension or filter requires a SQL expression (including time bucketing).
        if (plan.Joins.Count == 0 && plan.InvolvedModels.Count <= 1)
        {
            if (_sqlService is not null && RequiresSqlExpressionPath(plan.AnchorModel, plan.GroupByDimensions, plan.TimeGranularity, plan.Where))
            {
                return await ExecuteStarSchemaJoinAsync(principal, plan, ct).ConfigureAwait(false);
            }

            return await ExecuteSingleModelAggregationAsync(principal, plan, ct).ConfigureAwait(false);
        }

        // Check how many distinct semantic models own the required measures.
        var measureOwnerGroups = plan.RequiredMeasures.Values
            .GroupBy(rm => rm.Model.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // Multi-fact path: measures come from 2+ distinct semantic models -> evaluate per fact model at the requested grain and merge!
        if (measureOwnerGroups.Count > 1)
        {
            return await ExecuteMultiFactMergeAsync(principal, plan, measureOwnerGroups, ct).ConfigureAwait(false);
        }

        // Star-schema path: 1 fact model + N dimension models joined via entity relationships.
        return await ExecuteStarSchemaJoinAsync(principal, plan, ct).ConfigureAwait(false);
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

        // Map logical dimension names to physical column expressions (when expr differs from name) and time buckets.
        var logicalToPhysical = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var physicalToLogical = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var timeBuckets = new List<TimeBucketSpecification>();
        List<string>? physicalGroupBy = null;
        bool anyDimRenamed = false;

        if (plan.GroupByDimensions.Count > 0)
        {
            physicalGroupBy = new List<string>(plan.GroupByDimensions.Count);
            foreach (var dim in plan.GroupByDimensions)
            {
                string phys;
                if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, [plan.AnchorModel], out var timeRef) && timeRef is not null)
                {
                    var timeDim = timeRef.IsMetricTime
                        ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(plan.AnchorModel)
                        : plan.AnchorModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                    phys = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(plan.AnchorModel, timeRef.BaseDimensionName);
                    var effectiveGrain = timeRef.Grain ?? timeDim?.TimeGranularity ?? plan.TimeGranularity;
                    if (!string.IsNullOrWhiteSpace(effectiveGrain) && SemanticTimeGrainHelper.IsStandardGranularity(effectiveGrain))
                    {
                        timeBuckets.Add(new TimeBucketSpecification(phys, SemanticTimeGrainHelper.ToTimeBucketInterval(effectiveGrain)));
                    }
                }
                else
                {
                    var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
                    phys = ResolveDimensionColumnExpr(plan.AnchorModel, leaf);
                    logicalToPhysical[leaf] = phys;
                }

                physicalGroupBy.Add(phys);
                logicalToPhysical[dim] = phys;
                physicalToLogical[phys] = dim;
                if (!string.Equals(phys, dim, StringComparison.OrdinalIgnoreCase))
                {
                    anyDimRenamed = true;
                }
            }
        }

        var effectiveWhere = RewriteSingleModelWhere(plan.Where, plan.AnchorModel);
        var effectiveOrderBy = RewriteSingleModelOrderBy(plan.OrderBy, plan.AnchorModel);
        bool canOrderAtMeasureStage = SemanticPostProcessor.TryMapOrderByToMeasureStage(plan, HasCumulativeOrOffsetMetrics(plan), out _);

        var aggQuery = new AggregationQuery(
            Table: table.Identifier,
            GroupBy: physicalGroupBy,
            Aggregates: aggregateSelections,
            Where: effectiveWhere,
            OrderBy: canOrderAtMeasureStage ? effectiveOrderBy : null,
            Limit: canOrderAtMeasureStage ? plan.Limit : null,
            MinGroupSizeOverride: plan.MinGroupSizeOverride,
            SmallGroupStrategyOverride: plan.SmallGroupStrategyOverride,
            Transport: SqlTransports.WebSql,
            BypassTableConsent: plan.HasMetricScopedConsent,
            PreEvaluatedDecision: decision,
            TimeBuckets: timeBuckets.Count > 0 ? timeBuckets : null)
        {
            SemanticResolvedMinGroupSize = plan.ResolvedMinGroupSize
        };

        var aggResult = await _aggregationService.ExecuteAggregationAsync(principal, aggQuery, ct).ConfigureAwait(false);
        if (!anyDimRenamed)
        {
            return new SemanticBackendResult(aggResult.Groups, aggResult.Totals, aggResult.Metadata, BackendName, EnforcementMode);
        }

        var remappedGroups = aggResult.Groups.Select(row =>
        {
            var mappedKey = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var dim in plan.GroupByDimensions)
            {
                var phys = logicalToPhysical[dim];
                if (row.GroupKey.TryGetValue(phys, out var v) || row.GroupKey.TryGetValue(dim, out v))
                {
                    mappedKey[dim] = v;
                }
            }

            return row with { GroupKey = mappedKey };
        }).ToList();

        return new SemanticBackendResult(remappedGroups, aggResult.Totals, aggResult.Metadata, BackendName, EnforcementMode);
    }

    private async Task<SemanticBackendResult> ExecuteStarSchemaJoinAsync(
        ClaimsPrincipal principal,
        SemanticQueryPlan plan,
        CancellationToken ct)
    {
        if (_sqlService is null)
        {
            throw new InvalidOperationException("Governed SQL execution service is required to execute cross-model semantic entity joins.");
        }

        SemanticGroupSizePolicy.ValidatePlanColumns(plan, ResolveMeasureColumn, ParseAggregateFunction);

        var effectiveMinGroup = plan.ResolvedMinGroupSize ?? await SemanticGroupSizePolicy
            .ResolveAsync(plan, _analyticsOptions, _protectionProvider, _logger, ct)
            .ConfigureAwait(false);
        int effectiveMinGroupSize = effectiveMinGroup.Value;
        SemanticGroupSizePolicy.EnforceNegatedFilterGuard(plan, effectiveMinGroupSize, _analyticsOptions.Privacy.RestrictNegatedFilters);
        EnforceExtremeAggregateRule(plan, effectiveMinGroupSize, SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan));

        int maxGroups = GovernedAggregationService.ResolveMaxGroupsCap(_analyticsOptions);
        var sql = BuildJoinedAggregationSql(plan, maxGroups);
        var (clientParams, gatewayParams) = SplitPlanParameters(plan.Parameters, plan.Where?.Parameters);
        var anchorTable = plan.ResolvedTables[plan.AnchorModel.Name];

        var sqlRequest = new GovernedSqlQueryRequest(
            Sql: sql,
            Parameters: clientParams,
            DataSourceName: anchorTable.Identifier.Domain,
            Transport: SqlTransports.WebSql,
            PlannedTableRead: true)
        {
            GatewayParameters = gatewayParams,
            PlannedTableDecisions = SemanticGroupSizePolicy.BuildPlannedTableDecisions(plan)
        };

        var sqlResult = await _sqlService.ExecuteQueryBufferedAsync(sqlRequest, principal, ct).ConfigureAwait(false);
        bool sourceTruncated = sqlResult.Truncated || sqlResult.Rows.Count > maxGroups;
        var boundedRows = sqlResult.Rows.Count > maxGroups ? sqlResult.Rows.Take(maxGroups).ToList() : sqlResult.Rows;

        var builtGroups = new List<AggregationGroupRow>(boundedRows.Count);
        foreach (var row in boundedRows)
        {
            long groupCount = row.TryGetValue(InternalGroupCountAlias, out var cntObj) && cntObj is not null
                ? Convert.ToInt64(cntObj, CultureInfo.InvariantCulture)
                : 0L;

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

            builtGroups.Add(new AggregationGroupRow(key, groupCount, aggs));
        }

        var (keptGroups, suppressedList) = SemanticGroupSizePolicy.SplitSmallGroups(
            builtGroups, g => effectiveMinGroupSize > 1 && g.Count < effectiveMinGroupSize, static g => g.Count, static g => g.GroupKey, grouped: plan.GroupByDimensions.Count > 0 || plan.TimeGranularity is not null);
        int suppressedGroups = suppressedList.Count;
        long suppressedRows = suppressedList.Sum(g => g.Count);

        IReadOnlyList<AggregationGroupRow> finalGroups = keptGroups;
        bool limitTruncated = false;
        if (SemanticPostProcessor.TryMapOrderByToMeasureStage(plan, HasCumulativeOrOffsetMetrics(plan), out var mappedOrderBy))
        {
            int? effectiveLimit = plan.Limit is > 0 ? Math.Min(plan.Limit.Value, maxGroups) : null;
            (finalGroups, limitTruncated) = SemanticPostProcessor.ApplyOrderAndLimit(keptGroups, mappedOrderBy, effectiveLimit);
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

    private async Task<SemanticBackendResult> ExecuteMultiFactMergeAsync(
        ClaimsPrincipal principal,
        SemanticQueryPlan plan,
        List<IGrouping<string, ResolvedSemanticMeasure>> measureOwnerGroups,
        CancellationToken ct)
    {
        var effectiveMinGroup = plan.ResolvedMinGroupSize ?? await SemanticGroupSizePolicy
            .ResolveAsync(plan, _analyticsOptions, _protectionProvider, _logger, ct)
            .ConfigureAwait(false);
        SemanticGroupSizePolicy.EnforceNegatedFilterGuard(plan, effectiveMinGroup.Value, _analyticsOptions.Privacy.RestrictNegatedFilters);

        var mergedByKey = new Dictionary<string, (Dictionary<string, object?> Key, Dictionary<string, object?> Aggregates, long RowCount)>(StringComparer.Ordinal);
        bool anySuppressed = false;
        bool anyTruncated = false;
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
                AddDimensionForMultiFactLeg(dim, plan, factModel, neededDimModels, subDimToModel, subJoins);
            }

            if (plan.Where?.ReferencedColumns is { Count: > 0 })
            {
                foreach (var filterCol in plan.Where.ReferencedColumns)
                {
                    AddDimensionForMultiFactLeg(filterCol, plan, factModel, neededDimModels, subDimToModel, subJoins);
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

            // Dispatch to Databricks metric view backend if it can handle this fact model (unless sql_engine was forced on a table-backed model).
            bool allowDelegateMetricView = !string.Equals(plan.PreferredBackend, SemanticBackendKind.SqlEngine, StringComparison.OrdinalIgnoreCase) ||
                (subTables.TryGetValue(factModel.Name, out var factTbl) && factTbl.Table.ObjectKind == DiscoveryObjectKind.MetricView);
            ISemanticQueryBackend? delegateBackend = allowDelegateMetricView && _databricksBackend is not null && _databricksBackend.CanHandle(subPlan)
                ? _databricksBackend
                : null;
            SemanticBackendResult subResult = delegateBackend is not null
                ? await delegateBackend.ExecuteAsync(principal, subPlan, ct).ConfigureAwait(false)
                : subPlan.Joins.Count == 0 && !(_sqlService is not null && RequiresSqlExpressionPath(factModel, subPlan.GroupByDimensions, subPlan.TimeGranularity, subPlan.Where))
                    ? await ExecuteSingleModelAggregationAsync(principal, subPlan, ct).ConfigureAwait(false)
                    : await ExecuteStarSchemaJoinAsync(principal, subPlan, ct).ConfigureAwait(false);

            usedBackends.Add(subResult.BackendName);
            anySuppressed |= subResult.Metadata.Suppressed;
            anyTruncated |= subResult.Metadata.Truncated;
            totalSuppressedGroups += subResult.Metadata.SuppressedGroupsCount;
            totalSuppressedRows += subResult.Metadata.SuppressedRowsCount;

            foreach (var row in subResult.Groups)
            {
                var groupKeyStr = BuildCanonicalGroupKeyString(row.GroupKey, plan.GroupByDimensions, plan.InvolvedModels, plan.TimeGranularity);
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

        IReadOnlyList<AggregationGroupRow> finalGroups = mergedGroups;
        if (SemanticPostProcessor.TryMapOrderByToMeasureStage(plan, HasCumulativeOrOffsetMetrics(plan), out var mappedOrderBy))
        {
            int maxGroups = GovernedAggregationService.ResolveMaxGroupsCap(_analyticsOptions);
            int? effectiveLimit = plan.Limit is > 0 ? Math.Min(plan.Limit.Value, maxGroups) : null;
            (finalGroups, var limitTruncated) = SemanticPostProcessor.ApplyOrderAndLimit(mergedGroups, mappedOrderBy, effectiveLimit);
            anyTruncated |= limitTruncated;
        }

        var metadata = new AggregationMetadata(
            MinimumGroupSize: effectiveMinGroup.Value,
            Strategy: SemanticGroupSizePolicy.ResolveEffectiveStrategy(_analyticsOptions, plan),
            Suppressed: anySuppressed,
            SuppressedGroupsCount: totalSuppressedGroups,
            SuppressedRowsCount: totalSuppressedRows,
            MergedIntoOther: false,
            Truncated: anyTruncated,
            MinimumGroupSizeSource: effectiveMinGroup.Source);

        var reportedBackend = usedBackends.Count == 1 ? usedBackends.First() : SemanticBackendKind.SqlEngine;
        var reportedEnforcement = usedBackends.Contains(SemanticBackendKind.DatabricksMetricView)
            ? SemanticEnforcementMode.Hybrid
            : SemanticEnforcementMode.AutherisGateway;

        return new SemanticBackendResult(finalGroups, Totals: null, metadata, reportedBackend, reportedEnforcement);
    }

    internal static string BuildJoinedAggregationSql(SemanticQueryPlan plan, int? maxGroupsLimit = null)
    {
        // Assign deterministic short aliases m0, m1, ... to each involved model.
        var modelAliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var modelsByName = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < plan.InvolvedModels.Count; i++)
        {
            modelAliases[plan.InvolvedModels[i].Name] = $"m{i}";
            modelsByName[plan.InvolvedModels[i].Name] = plan.InvolvedModels[i];
        }

        var sb = new StringBuilder();
        sb.Append("SELECT ");

        var selectParts = new List<string>();
        var groupByParts = new List<string>();

        foreach (var dim in plan.GroupByDimensions)
        {
            var (selectExpr, groupExpr) = BuildSelectAndGroupExpressionForDim(dim, plan, modelAliases, modelsByName);
            selectParts.Add($"{selectExpr} AS {QuoteIdentifier(dim)}");
            groupByParts.Add(groupExpr);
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
            sb.Append(SemanticSqlColumnQualifier.FormatColumnExpression(leftAlias, join.LeftColumn));
            sb.Append(" = ");
            sb.Append(SemanticSqlColumnQualifier.FormatColumnExpression(rightAlias, join.RightColumn));
        }

        if (plan.Where is not null && !string.IsNullOrWhiteSpace(plan.Where.SqlPredicate))
        {
            sb.Append(" WHERE (");
            sb.Append(QualifyWhereColumns(plan.Where.SqlPredicate, plan, modelAliases));
            sb.Append(')');
        }

        if (groupByParts.Count > 0)
        {
            sb.Append(" GROUP BY ");
            sb.Append(string.Join(", ", groupByParts));
        }

        var orderByClause = SemanticPostProcessor.BuildSqlOrderByClause(plan, HasCumulativeOrOffsetMetrics(plan), QuoteIdentifier);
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

    internal static string QualifyWhereColumns(
        string predicate,
        SemanticQueryPlan plan,
        Dictionary<string, string> modelAliases)
    {
        var modelsByName = plan.InvolvedModels.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
        var mappings = new Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget>(StringComparer.OrdinalIgnoreCase);

        // 1. Explicit dimension-to-model assignments (including entity__dim and time__grain qualified entries).
        foreach (var (dimKey, ownerModelName) in plan.DimensionToModel)
        {
            if (!modelAliases.TryGetValue(ownerModelName, out var alias))
            {
                continue;
            }

            var ownerModel = modelsByName.TryGetValue(ownerModelName, out var mdl) ? mdl : plan.AnchorModel;
            if (SemanticTimeGrainHelper.TryParseDimensionRef(dimKey, plan.InvolvedModels, out var timeRef) && timeRef is not null)
            {
                var timeDim = timeRef.IsMetricTime
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel)
                    : ownerModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                var tPhys = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(ownerModel, timeRef.BaseDimensionName);
                var expr = !string.IsNullOrWhiteSpace(timeRef.Grain) && SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain)
                    ? $"DATE_TRUNC('{SemanticTimeGrainHelper.NormalizeGranularity(timeRef.Grain)}', {tPhys})"
                    : tPhys;
                mappings[dimKey] = new SemanticSqlColumnQualifier.ColumnTarget(alias, expr);
                continue;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dimKey);
            var physExpr = ResolveDimensionColumnExpr(ownerModel, leaf);
            mappings[dimKey] = new SemanticSqlColumnQualifier.ColumnTarget(alias, physExpr);
            if (SemanticSqlColumnQualifier.IsPlainIdentifier(physExpr))
            {
                mappings.TryAdd(physExpr, new SemanticSqlColumnQualifier.ColumnTarget(alias, physExpr));
            }
        }

        AddTimeDimensionWhereMappings(plan, modelAliases, modelsByName, mappings);

        // 2. All declared dimensions and entities on every involved model (anchor first so anchor wins ties).
        foreach (var model in plan.InvolvedModels)
        {
            if (!modelAliases.TryGetValue(model.Name, out var alias))
            {
                continue;
            }

            var primaryKeys = model.Entities
                .Where(e => string.Equals(e.Type, "primary", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(e.Type, "unique", StringComparison.OrdinalIgnoreCase))
                .ToList();

            foreach (var dim in model.Dimensions)
            {
                var target = new SemanticSqlColumnQualifier.ColumnTarget(alias, dim.ColumnExpr);
                mappings.TryAdd(dim.Name, target);
                if (SemanticSqlColumnQualifier.IsPlainIdentifier(dim.ColumnExpr))
                {
                    mappings.TryAdd(dim.ColumnExpr, target);
                }

                foreach (var pk in primaryKeys)
                {
                    mappings[$"{pk.Name}__{dim.Name}"] = target;
                    if (!string.IsNullOrWhiteSpace(pk.Role))
                    {
                        mappings[$"{pk.Role}__{dim.Name}"] = target;
                    }
                }
            }

            foreach (var ent in model.Entities)
            {
                var target = new SemanticSqlColumnQualifier.ColumnTarget(alias, ent.ColumnExpr);
                mappings.TryAdd(ent.Name, target);
                if (SemanticSqlColumnQualifier.IsPlainIdentifier(ent.ColumnExpr))
                {
                    mappings.TryAdd(ent.ColumnExpr, target);
                }
            }
        }

        // 3. Remaining physical columns on the anchor table.
        if (modelAliases.TryGetValue(plan.AnchorModel.Name, out var anchorAlias) &&
            plan.ResolvedTables.TryGetValue(plan.AnchorModel.Name, out var anchorTable))
        {
            foreach (var col in anchorTable.Columns)
            {
                mappings.TryAdd(col.ColumnName, new SemanticSqlColumnQualifier.ColumnTarget(anchorAlias, SemanticSqlColumnQualifier.AsColumnReference(col.ColumnName)));
            }
        }

        return SemanticSqlColumnQualifier.Rewrite(predicate, mappings, quotePlainIdentifiers: true);
    }

    internal static string ResolveDimensionColumnExpr(DbtSemanticModel model, string dimName)
    {
        var dim = model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase));
        if (dim is not null)
        {
            return dim.ColumnExpr;
        }

        var ent = model.Entities.FirstOrDefault(e => string.Equals(e.Name, dimName, StringComparison.OrdinalIgnoreCase));
        if (ent is not null)
        {
            return ent.ColumnExpr;
        }

        // Not declared: the name is a request or catalog column name, never an expression.
        return SemanticSqlColumnQualifier.AsColumnReference(dimName);
    }

    private static TableFilterClause? RewriteSingleModelWhere(TableFilterClause? where, DbtSemanticModel model)
    {
        if (where is null || string.IsNullOrWhiteSpace(where.SqlPredicate))
        {
            return where;
        }

        var renames = BuildSingleModelColumnRenames(model);
        AddTimeRenamesForSingleModel(model, where, orderBy: null, renames);
        if (renames.Count == 0)
        {
            return where;
        }

        var rewrittenSql = SemanticSqlColumnQualifier.Rewrite(where.SqlPredicate, renames, quotePlainIdentifiers: false);
        var rewrittenRefs = where.ReferencedColumns
            .SelectMany(c => ResolvePhysicalColumnNamesForSingleModel(c, model))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var rewrittenConstrained = where.ConstrainedColumns?
            .SelectMany(c => ResolvePhysicalColumnNamesForSingleModel(c, model))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var original = where;
        return where with
        {
            SqlPredicate = rewrittenSql,
            ReferencedColumns = rewrittenRefs,
            ConstrainedColumns = rewrittenConstrained,
            TrinoSqlFactory = resolve => SemanticSqlColumnQualifier.Rewrite(original.GetTrinoPredicate(resolve), renames, quotePlainIdentifiers: false)
        };
    }

    private static IReadOnlyList<string> ResolvePhysicalColumnNamesForSingleModel(string logicalColumn, DbtSemanticModel model)
    {
        if (SemanticTimeGrainHelper.TryParseDimensionRef(logicalColumn, [model], out var timeRef) && timeRef is not null)
        {
            var timeDim = timeRef.IsMetricTime
                ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
            var baseExpr = timeDim?.ColumnExpr ?? ResolveDimensionColumnExpr(model, timeRef.BaseDimensionName);
            return ExtractPhysicalColumnNames(baseExpr);
        }

        var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(logicalColumn);
        var dim = model.Dimensions.FirstOrDefault(d =>
            string.Equals(d.Name, logicalColumn, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(d.Name, leaf, StringComparison.OrdinalIgnoreCase));
        if (dim is not null)
        {
            return ExtractPhysicalColumnNames(dim.ColumnExpr);
        }

        var ent = model.Entities.FirstOrDefault(e =>
            string.Equals(e.Name, logicalColumn, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(e.Name, leaf, StringComparison.OrdinalIgnoreCase));
        if (ent is not null)
        {
            return ExtractPhysicalColumnNames(ent.ColumnExpr);
        }

        return [logicalColumn];
    }

    private static IReadOnlyList<string> ExtractPhysicalColumnNames(string expr)
    {
        var trimmed = expr.Trim();
        if (SemanticSqlColumnQualifier.IsPlainIdentifier(trimmed))
        {
            return [trimmed];
        }

        return SemanticSqlColumnQualifier.ExtractColumnIdentifiers(trimmed);
    }

    private static void AddDimensionForMultiFactLeg(
        string dim,
        SemanticQueryPlan plan,
        DbtSemanticModel factModel,
        HashSet<string> neededDimModels,
        Dictionary<string, string> subDimToModel,
        List<SemanticModelJoin> subJoins)
    {
        if (string.IsNullOrWhiteSpace(dim))
        {
            return;
        }

        if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, plan.InvolvedModels, out var timeRef) && timeRef is not null)
        {
            if (timeRef.IsMetricTime || HasDimensionOrEntity(factModel, timeRef.BaseDimensionName))
            {
                subDimToModel[dim] = factModel.Name;
                subDimToModel.TryAdd(timeRef.BaseDimensionName, factModel.Name);
                return;
            }
        }

        var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dim);
        bool explicitlyAssignedElsewhere = dim.Contains("__", StringComparison.Ordinal) &&
            plan.DimensionToModel.TryGetValue(dim, out var explicitOwner) &&
            !string.Equals(explicitOwner, factModel.Name, StringComparison.OrdinalIgnoreCase);

        if (!explicitlyAssignedElsewhere && HasDimensionOrEntity(factModel, leaf))
        {
            subDimToModel[dim] = factModel.Name;
            subDimToModel.TryAdd(leaf, factModel.Name);
            return;
        }

        var lookupLeaf = timeRef is { IsMetricTime: false } ? timeRef.BaseDimensionName : leaf;
        var directJoin = plan.Joins.FirstOrDefault(j =>
            (string.Equals(j.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase) &&
             plan.InvolvedModels.Any(m => string.Equals(m.Name, j.RightModel, StringComparison.OrdinalIgnoreCase) &&
                                          HasDimensionOrEntity(m, lookupLeaf) &&
                                          SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(factModel, m, plan.InvolvedModels))) ||
            (string.Equals(j.RightModel, factModel.Name, StringComparison.OrdinalIgnoreCase) &&
             plan.InvolvedModels.Any(m => string.Equals(m.Name, j.LeftModel, StringComparison.OrdinalIgnoreCase) &&
                                          HasDimensionOrEntity(m, lookupLeaf) &&
                                          SemanticEntityJoinPlanner.CanReachModelWithoutFanOut(factModel, m, plan.InvolvedModels))));

        if (directJoin is not null)
        {
            var otherModel = string.Equals(directJoin.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase)
                ? directJoin.RightModel
                : directJoin.LeftModel;
            var orientedJoin = string.Equals(directJoin.LeftModel, factModel.Name, StringComparison.OrdinalIgnoreCase)
                ? directJoin
                : new SemanticModelJoin(factModel.Name, otherModel, directJoin.EntityName, directJoin.RightColumn, directJoin.LeftColumn, "LEFT");
            neededDimModels.Add(otherModel);
            subDimToModel[dim] = otherModel;
            subDimToModel.TryAdd(lookupLeaf, otherModel);
            if (!subJoins.Any(j => string.Equals(j.LeftModel, orientedJoin.LeftModel, StringComparison.OrdinalIgnoreCase) &&
                                   string.Equals(j.RightModel, orientedJoin.RightModel, StringComparison.OrdinalIgnoreCase)))
            {
                subJoins.Add(orientedJoin);
            }

            return;
        }

        if (plan.DimensionToModel.TryGetValue(dim, out var dimModelName) ||
            plan.DimensionToModel.TryGetValue(lookupLeaf, out dimModelName))
        {
            var dimModelObj = plan.InvolvedModels.FirstOrDefault(m => string.Equals(m.Name, dimModelName, StringComparison.OrdinalIgnoreCase));
            if (dimModelObj is not null && !string.Equals(dimModelObj.Name, factModel.Name, StringComparison.OrdinalIgnoreCase))
            {
                var safePath = SemanticEntityJoinPlanner.FindShortestEntityJoinPath([factModel], dimModelObj, plan.InvolvedModels, allowFanOut: false);
                if (safePath is not null)
                {
                    foreach (var step in safePath)
                    {
                        neededDimModels.Add(step.RightModel);
                        if (!subJoins.Any(j => string.Equals(j.LeftModel, step.LeftModel, StringComparison.OrdinalIgnoreCase) &&
                                               string.Equals(j.RightModel, step.RightModel, StringComparison.OrdinalIgnoreCase)))
                        {
                            subJoins.Add(step);
                        }
                    }

                    subDimToModel[dim] = dimModelName;
                    subDimToModel.TryAdd(lookupLeaf, dimModelName);
                    return;
                }
            }

            neededDimModels.Add(dimModelName);
            subDimToModel[dim] = dimModelName;
            subDimToModel.TryAdd(lookupLeaf, dimModelName);
        }
    }

    private static IReadOnlyList<TableOrderBy>? RewriteSingleModelOrderBy(IReadOnlyList<TableOrderBy>? orderBy, DbtSemanticModel model)
    {
        if (orderBy is not { Count: > 0 })
        {
            return orderBy;
        }

        var renames = BuildSingleModelColumnRenames(model);
        AddTimeRenamesForSingleModel(model, where: null, orderBy, renames);
        if (renames.Count == 0)
        {
            return orderBy;
        }

        return orderBy
            .Select(o => renames.TryGetValue(o.Column, out var t) ? o with { Column = t.PhysicalExpr } : o)
            .ToList();
    }

    private static Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget> BuildSingleModelColumnRenames(DbtSemanticModel model)
    {
        var renames = new Dictionary<string, SemanticSqlColumnQualifier.ColumnTarget>(StringComparer.OrdinalIgnoreCase);
        foreach (var dim in model.Dimensions)
        {
            if (!string.Equals(dim.ColumnExpr, dim.Name, StringComparison.OrdinalIgnoreCase))
            {
                renames[dim.Name] = new SemanticSqlColumnQualifier.ColumnTarget(null, dim.ColumnExpr);
            }
        }

        foreach (var ent in model.Entities)
        {
            if (!string.Equals(ent.ColumnExpr, ent.Name, StringComparison.OrdinalIgnoreCase))
            {
                renames[ent.Name] = new SemanticSqlColumnQualifier.ColumnTarget(null, ent.ColumnExpr);
            }
        }

        return renames;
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

    private static bool HasDimensionOrEntity(DbtSemanticModel model, string name) =>
        model.Dimensions.Any(d => string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)) ||
        model.Entities.Any(e => string.Equals(e.Name, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The parameters of a planned semantic read, split by origin: the generated filter parameters
    /// (<see cref="TreeFilterClauseBuilder.ParameterPrefix"/>) travel as gateway parameters, the only channel a planned read binds them on;
    /// every other name stays a client parameter. Empty maps are returned as null.
    /// </summary>
    internal static (IReadOnlyDictionary<string, object?>? Client, IReadOnlyDictionary<string, object?>? Gateway) SplitPlanParameters(
        IReadOnlyDictionary<string, object?>? primary,
        IReadOnlyDictionary<string, object?>? secondary)
    {
        Dictionary<string, object?>? client = null;
        Dictionary<string, object?>? gateway = null;
        var gatewayPrefix = TreeFilterClauseBuilder.ParameterPrefix.TrimStart('@');

        void Add(IReadOnlyDictionary<string, object?>? source)
        {
            if (source is null)
            {
                return;
            }

            foreach (var (k, v) in source)
            {
                if (k.TrimStart('@').StartsWith(gatewayPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    (gateway ??= new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase))[k] = v;
                }
                else
                {
                    (client ??= new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase))[k] = v;
                }
            }
        }

        Add(primary);
        Add(secondary);
        return (client, gateway);
    }

    /// <summary>The rule for MIN, MAX and COUNT DISTINCT with the measure columns of this backend.</summary>
    internal static void EnforceExtremeAggregateRule(SemanticQueryPlan plan, int minGroupSize, SmallGroupStrategy strategy) =>
        SemanticGroupSizePolicy.EnforceExtremeAggregateRule(plan, minGroupSize, strategy, ResolveMeasureColumn, ParseAggregateFunction);

    /// <summary>The column access and masking checks of this backend's plan, without reading (the plan-only path of the dry run).</summary>
    internal static void ValidatePlanColumnsWithoutReading(SemanticQueryPlan plan) =>
        SemanticGroupSizePolicy.ValidatePlanColumns(plan, ResolveMeasureColumn, ParseAggregateFunction);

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
