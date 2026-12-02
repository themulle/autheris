namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class SemanticMetricQueryService
{
    private static void ValidateTimeGranularities(
        DbtMetric metric,
        string? requestTimeGranularity,
        IReadOnlyList<string>? groupBy,
        TableFilterClause? where,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        var ownerModel = TryFindMetricAnchorModel(metric, allModels);
        var defaultTimeDim = ownerModel is not null
            ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(ownerModel, metric)
            : null;

        if (!string.IsNullOrWhiteSpace(requestTimeGranularity))
        {
            SemanticTimeGrainHelper.ValidateGrainAllowed(requestTimeGranularity, metric, defaultTimeDim, nameof(requestTimeGranularity));
        }

        if (groupBy is { Count: > 0 })
        {
            foreach (var dim in groupBy)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, allModels, out var timeRef) &&
                    timeRef is not null &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    var specificDim = timeRef.IsMetricTime
                        ? defaultTimeDim
                        : FindTimeDimensionAcrossModels(timeRef.BaseDimensionName, ownerModel, allModels);
                    SemanticTimeGrainHelper.ValidateGrainAllowed(timeRef.Grain, metric, specificDim, nameof(groupBy));
                }
            }
        }

        if (where?.ReferencedColumns is { Count: > 0 })
        {
            foreach (var col in where.ReferencedColumns)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(col, allModels, out var timeRef) &&
                    timeRef is not null &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    var specificDim = timeRef.IsMetricTime
                        ? defaultTimeDim
                        : FindTimeDimensionAcrossModels(timeRef.BaseDimensionName, ownerModel, allModels);
                    SemanticTimeGrainHelper.ValidateGrainAllowed(timeRef.Grain, metric, specificDim, nameof(where));
                }
            }
        }
    }

    private static void ValidateInvolvedModelTimeGranularities(
        IEnumerable<DbtMetric> dependencyMetrics,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        string? requestTimeGranularity,
        IReadOnlyList<string>? groupBy,
        TableFilterClause? where)
    {
        var grains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(requestTimeGranularity))
        {
            grains.Add(requestTimeGranularity.Trim());
        }

        if (groupBy is { Count: > 0 })
        {
            foreach (var dim in groupBy)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(dim, involvedModels, out var timeRef) &&
                    timeRef is { IsMetricTime: true } &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    grains.Add(timeRef.Grain);
                }
            }
        }

        if (where?.ReferencedColumns is { Count: > 0 })
        {
            foreach (var col in where.ReferencedColumns)
            {
                if (SemanticTimeGrainHelper.TryParseDimensionRef(col, involvedModels, out var timeRef) &&
                    timeRef is { IsMetricTime: true } &&
                    !string.IsNullOrWhiteSpace(timeRef.Grain))
                {
                    grains.Add(timeRef.Grain);
                }
            }
        }

        if (grains.Count == 0)
        {
            return;
        }

        foreach (var grain in grains)
        {
            foreach (var depMetric in dependencyMetrics)
            {
                var owner = TryFindMetricAnchorModel(depMetric, involvedModels);
                var timeDim = owner is not null
                    ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(owner, depMetric)
                    : null;
                SemanticTimeGrainHelper.ValidateGrainAllowed(grain, depMetric, timeDim);
            }

            foreach (var mdl in involvedModels)
            {
                if (mdl.Measures.Count == 0 && !dependencyMetrics.Any(m => string.Equals(m.AggregationParams?.SemanticModel, mdl.Name, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                var timeDim = SemanticTimeGrainHelper.ResolveTimeDimensionForModel(mdl);
                if (timeDim is not null && dependencyMetrics.FirstOrDefault() is { } firstMetric)
                {
                    if (timeDim.AllowedTimeGranularities is { Count: > 0 } dimAllowed &&
                        !dimAllowed.Any(g => string.Equals(g?.Trim(), grain.Trim(), StringComparison.OrdinalIgnoreCase)))
                    {
                        throw new SemanticTimeGrainNotAllowedException(
                            $"Time granularity '{grain}' is not permitted for time dimension '{timeDim.Name}' on model '{mdl.Name}'.");
                    }

                    if (!string.IsNullOrWhiteSpace(timeDim.TimeGranularity) &&
                        !SemanticTimeGrainHelper.CanRollUp(timeDim.TimeGranularity, grain))
                    {
                        throw new SemanticTimeGrainNotAllowedException(
                            $"Time granularity '{grain}' is finer than base granularity '{timeDim.TimeGranularity}' on time dimension '{timeDim.Name}'.");
                    }
                }
            }
        }
    }

    private static DbtSemanticModel? TryFindMetricAnchorModel(DbtMetric metric, IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (metric.AggregationParams is { } ap)
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, ap.SemanticModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Meta.TryGetValue("model", out var metaModel) || metric.Meta.TryGetValue("semantic_model", out metaModel))
        {
            return allModels.FirstOrDefault(m => string.Equals(m.Name, metaModel, StringComparison.OrdinalIgnoreCase));
        }

        if (metric.Measures.Count > 0)
        {
            return allModels.FirstOrDefault(m =>
                m.Measures.Any(ms => string.Equals(ms.Name, metric.Measures[0], StringComparison.OrdinalIgnoreCase)));
        }

        return allModels.FirstOrDefault();
    }

    private static DbtDimension? FindTimeDimensionAcrossModels(
        string dimName,
        DbtSemanticModel? preferredModel,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (preferredModel is not null)
        {
            var onPreferred = preferredModel.Dimensions.FirstOrDefault(d => string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase));
            if (onPreferred is not null)
            {
                return onPreferred;
            }
        }

        return allModels
            .SelectMany(m => m.Dimensions)
            .FirstOrDefault(d => string.Equals(d.Name, dimName, StringComparison.OrdinalIgnoreCase));
    }

    private static void EnsureTimeDimensionForOffsets(
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> allModels)
    {
        if (!evalPlan.HasOffsetInputs)
        {
            return;
        }

        bool hasTimeInGroupBy = groupBy is { Count: > 0 } &&
            groupBy.Any(d => SemanticTimeGrainHelper.TryParseDimensionRef(d, allModels, out _));
        if (!hasTimeInGroupBy)
        {
            throw new ArgumentException("Metrics with offset_window or offset_to_grain require a time dimension in GROUP BY.", nameof(groupBy));
        }
    }

    private static (TableFilterClause? ExecutionWhere, Expression? PostTimeWhereAst) PartitionWhereForTimeWindowedEvaluation(
        TableFilterClause? requestWhere,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        if (requestWhere is null || string.IsNullOrWhiteSpace(requestWhere.SqlPredicate))
        {
            return (requestWhere, null);
        }

        bool hasTimeDimInGroupBy = groupBy is { Count: > 0 } &&
            groupBy.Any(d => SemanticTimeGrainHelper.TryParseDimensionRef(d, involvedModels, out _));
        bool needsTimeWindowedEval = evalPlan.HasCumulativeMetrics || evalPlan.HasOffsetInputs;
        bool hasTimeGrainFilter = requestWhere.ReferencedColumns.Any(c =>
            SemanticTimeGrainHelper.TryParseDimensionRef(c, involvedModels, out var tr) &&
            tr is not null &&
            !string.IsNullOrWhiteSpace(tr.Grain));

        if (!hasTimeDimInGroupBy || (!needsTimeWindowedEval && !hasTimeGrainFilter))
        {
            return (requestWhere, null);
        }

        Expression? parsedPredicate;
        try
        {
            var probeSql = $"SELECT 1 WHERE {requestWhere.SqlPredicate}";
            var (tree, _) = FastSqlEngine.Default.Parse(probeSql.AsMemory(), null, default);
            var stmt = new SqlAstBuilder(new AstBuilderOptions { EnforceFunctionPolicy = false, EnforceReadOnlyQueries = true }).BuildStatement(tree);
            parsedPredicate = (stmt as SelectStatement)?.Body is QuerySpecification qs ? qs.Where : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // If the predicate uses syntax outside FastSqlEngine, fail closed by keeping it on the backend.
            return (requestWhere, null);
        }

        if (parsedPredicate is null)
        {
            return (requestWhere, null);
        }

        var conjuncts = new List<Expression>();
        FlattenAndConjuncts(parsedPredicate, conjuncts);

        var timeConjuncts = new List<Expression>();
        var nonTimeConjuncts = new List<Expression>();
        var timeCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nonTimeCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var conj in conjuncts)
        {
            var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            CollectColumnReferences(conj, cols);
            bool referencesTime = cols.Any(c => SemanticTimeGrainHelper.TryParseDimensionRef(c, involvedModels, out _));
            if (referencesTime)
            {
                timeConjuncts.Add(conj);
                timeCols.UnionWith(cols);
            }
            else
            {
                nonTimeConjuncts.Add(conj);
                nonTimeCols.UnionWith(cols);
            }
        }

        if (timeConjuncts.Count == 0)
        {
            return (requestWhere, null);
        }

        // Fail closed on masked or unavailable columns in the post-evaluation time filter before running any backend query.
        ValidatePostFilterColumnAccess(timeCols, involvedModels, resolvedTables, tableDecisions);

        var postTimeAst = CombineWithAnd(timeConjuncts);
        if (nonTimeConjuncts.Count == 0)
        {
            return (null, postTimeAst);
        }

        var nonTimeAst = CombineWithAnd(nonTimeConjuncts);
        var usedParams = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var renderedNonTime = SemanticWebSqlParser.RenderExpressionSql(nonTimeAst, requestWhere.Parameters, nonTimeCols, usedParams);
        var nonTimeClause = new TableFilterClause(renderedNonTime, usedParams, nonTimeCols.ToList())
        {
            ConstrainedColumns = nonTimeCols.ToList(),
            TrinoSqlFactory = _ => renderedNonTime
        };

        return (nonTimeClause, postTimeAst);
    }

    private static void ValidatePostFilterColumnAccess(
        HashSet<string> cols,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        foreach (var col in cols)
        {
            if (SemanticTimeGrainHelper.TryParseDimensionRef(col, involvedModels, out var timeRef) && timeRef is not null)
            {
                foreach (var model in involvedModels)
                {
                    var timeDim = timeRef.IsMetricTime
                        ? SemanticTimeGrainHelper.ResolveTimeDimensionForModel(model)
                        : model.Dimensions.FirstOrDefault(d => string.Equals(d.Name, timeRef.BaseDimensionName, StringComparison.OrdinalIgnoreCase));
                    if (timeDim is null)
                    {
                        continue;
                    }

                    CheckPhysicalColumnAccess(timeDim.ColumnExpr, model, resolvedTables, tableDecisions);
                }

                continue;
            }

            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(col);
            bool foundAny = false;
            foreach (var model in involvedModels)
            {
                var phys = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(model, leaf);
                if (resolvedTables.TryGetValue(model.Name, out var tbl) && tbl.GetColumn(phys) is not null)
                {
                    foundAny = true;
                    CheckPhysicalColumnAccess(phys, model, resolvedTables, tableDecisions);
                }
            }

            if (!foundAny)
            {
                throw new AggregationColumnUnavailableException();
            }
        }
    }

    private static void CheckPhysicalColumnAccess(
        string physCol,
        DbtSemanticModel model,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        if (!resolvedTables.TryGetValue(model.Name, out var tbl) ||
            !tableDecisions.TryGetValue(model.Name, out var decision))
        {
            return;
        }

        if (!SemanticSqlColumnQualifier.IsPlainIdentifier(physCol))
        {
            return;
        }

        var colMeta = tbl.GetColumn(physCol) ?? throw new AggregationColumnUnavailableException();
        var access = decision.GetEffectiveColumnAccess(colMeta.ColumnName, tbl);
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

    private static IReadOnlyList<AggregationGroupRow> ApplyPostTimeWhereFilter(
        IReadOnlyList<AggregationGroupRow> rows,
        Expression timeWhereAst,
        IReadOnlyDictionary<string, object?>? parameters,
        IReadOnlyList<string>? groupBy,
        IReadOnlyList<DbtSemanticModel> involvedModels)
    {
        if (rows.Count == 0)
        {
            return rows;
        }

        var referencedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        CollectColumnReferences(timeWhereAst, referencedCols);

        var timeGroupCol = groupBy?.FirstOrDefault(g => SemanticTimeGrainHelper.TryParseDimensionRef(g, involvedModels, out _));
        var flatRows = new List<Dictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var (k, v) in row.GroupKey) dict[k] = v;
            foreach (var (k, v) in row.Aggregates) dict[k] = v;

            if (timeGroupCol is not null && row.GroupKey.TryGetValue(timeGroupCol, out var timeVal))
            {
                foreach (var refCol in referencedCols)
                {
                    if (dict.ContainsKey(refCol))
                    {
                        continue;
                    }

                    if (SemanticTimeGrainHelper.TryParseDimensionRef(refCol, involvedModels, out var refTime) && refTime is not null)
                    {
                        if (!string.IsNullOrWhiteSpace(refTime.Grain) &&
                            SemanticTimeGrainHelper.IsStandardGranularity(refTime.Grain) &&
                            SemanticTimeGrainHelper.TryParseTemporalValue(timeVal, out var dto))
                        {
                            var trunc = SemanticTimeGrainHelper.TruncateToGrain(dto, refTime.Grain);
                            dict[refCol] = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(trunc, refTime.Grain);
                        }
                        else
                        {
                            dict[refCol] = timeVal;
                        }
                    }
                }
            }

            flatRows.Add(dict);
        }

        var survivingIndices = new List<int>();
        var emptyWindows = new Dictionary<Expression, object?[]>(ReferenceEqualityComparer.Instance);
        for (int i = 0; i < flatRows.Count; i++)
        {
            if (SemanticPostProcessor.EvaluateExpression(timeWhereAst, flatRows[i], i, parameters, emptyWindows) is true)
            {
                survivingIndices.Add(i);
            }
        }

        return survivingIndices.Select(idx => rows[idx]).ToList();
    }

    private async Task<IReadOnlyList<AggregationGroupRow>> AugmentWithTimeSpineOrOffsetTargetsAsync(
        IReadOnlyList<AggregationGroupRow> groups,
        ClaimsPrincipal principal,
        TenantId tenantId,
        TenantId catalogTenant,
        SemanticMetricEvaluationPlan evalPlan,
        Expression postTimeWhereAst,
        IReadOnlyDictionary<string, object?>? parameters,
        IReadOnlyList<string>? groupBy,
        string? timeGranularity,
        IReadOnlyList<DbtSemanticModel> involvedModels,
        CancellationToken ct)
    {
        if (groups.Count == 0 || groupBy is not { Count: > 0 })
        {
            return groups;
        }

        var timeGroupCol = groupBy.FirstOrDefault(g => SemanticTimeGrainHelper.TryParseDimensionRef(g, involvedModels, out _));
        if (timeGroupCol is null)
        {
            return groups;
        }

        string effectiveGrain = "day";
        if (SemanticTimeGrainHelper.TryParseDimensionRef(timeGroupCol, involvedModels, out var timeRef) &&
            !string.IsNullOrWhiteSpace(timeRef?.Grain) &&
            SemanticTimeGrainHelper.IsStandardGranularity(timeRef.Grain))
        {
            effectiveGrain = SemanticTimeGrainHelper.NormalizeGranularity(timeRef.Grain);
        }
        else if (!string.IsNullOrWhiteSpace(timeGranularity) && SemanticTimeGrainHelper.IsStandardGranularity(timeGranularity))
        {
            effectiveGrain = SemanticTimeGrainHelper.NormalizeGranularity(timeGranularity);
        }

        var partitionDims = groupBy.Where(d => !string.Equals(d, timeGroupCol, StringComparison.OrdinalIgnoreCase)).ToList();
        var existingKeys = new HashSet<string>(StringComparer.Ordinal);
        var partitions = new Dictionary<string, Dictionary<string, object?>>(StringComparer.Ordinal);

        foreach (var row in groups)
        {
            var pKey = BuildCanonicalPartitionKey(row.GroupKey, partitionDims);
            if (!partitions.ContainsKey(pKey))
            {
                var pDict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var pd in partitionDims)
                {
                    if (row.GroupKey.TryGetValue(pd, out var pv))
                    {
                        pDict[pd] = pv;
                    }
                }

                partitions[pKey] = pDict;
            }

            if (row.GroupKey.TryGetValue(timeGroupCol, out var tv))
            {
                var tKey = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(tv, effectiveGrain) ?? string.Empty;
                existingKeys.Add($"{pKey}\u001e{tKey}");
            }
        }

        var candidateTimes = new List<(DateTimeOffset Time, object Value)>();
        var timeSpines = await _catalogService.ListTimeSpinesAsync(catalogTenant, ct).ConfigureAwait(false);
        if (timeSpines.Count > 0 && _sqlExecutionService is not null)
        {
            var spineTimes = await TryLoadAuthorizedTimeSpineAsync(
                timeSpines,
                effectiveGrain,
                principal,
                tenantId,
                ct).ConfigureAwait(false);
            foreach (var st in spineTimes)
            {
                if (SemanticTimeGrainHelper.TryParseTemporalValue(st, out var dto))
                {
                    candidateTimes.Add((dto, st));
                }
            }
        }

        if (candidateTimes.Count == 0)
        {
            foreach (var row in groups)
            {
                if (!row.GroupKey.TryGetValue(timeGroupCol, out var tv) ||
                    !SemanticTimeGrainHelper.TryParseTemporalValue(tv, out var srcDto))
                {
                    continue;
                }

                foreach (var step in evalPlan.Evaluations)
                {
                    AddProjectedTargetsFromBindings(step, srcDto, effectiveGrain, candidateTimes);
                }
            }
        }

        if (candidateTimes.Count == 0)
        {
            return groups;
        }

        var result = new List<AggregationGroupRow>(groups);
        var seenCandidateKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (candTime, candVal) in candidateTimes)
        {
            var tKey = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(candTime, effectiveGrain) ?? string.Empty;
            if (string.IsNullOrEmpty(tKey))
            {
                continue;
            }

            foreach (var (pKey, pDict) in partitions)
            {
                var composite = $"{pKey}\u001e{tKey}";
                if (existingKeys.Contains(composite) || !seenCandidateKeys.Add(composite))
                {
                    continue;
                }

                var candidateKey = new Dictionary<string, object?>(pDict, StringComparer.OrdinalIgnoreCase)
                {
                    [timeGroupCol] = candVal
                };
                var probeRow = new AggregationGroupRow(candidateKey, Count: 0, new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase));
                if (ApplyPostTimeWhereFilter([probeRow], postTimeWhereAst, parameters, groupBy, involvedModels).Count > 0)
                {
                    result.Add(probeRow);
                    existingKeys.Add(composite);
                }
            }
        }

        return result;
    }

    private async Task<List<object>> TryLoadAuthorizedTimeSpineAsync(
        IReadOnlyList<DbtTimeSpine> timeSpines,
        string effectiveGrain,
        ClaimsPrincipal principal,
        TenantId tenantId,
        CancellationToken ct)
    {
        var spine = timeSpines.FirstOrDefault(s => SemanticTimeGrainHelper.CanRollUp(s.TimeGranularity, effectiveGrain));
        if (spine is null || !TableIdentifier.TryParse(spine.NodeRelation, out var spineId))
        {
            return [];
        }

        var spineMeta = await _metadataRepository.GetTableMetadataAsync(spineId, ct).ConfigureAwait(false);
        if (spineMeta is null || !spineMeta.Table.IsActive)
        {
            return [];
        }

        var secCtx = SecurityPrincipalContext.FromPrincipal(principal, tenantId);
        var decision = await _pdp.DecideReadAsync(spineMeta, secCtx, AccessTransport.Analytics, [spine.ColumnName], _logger, ct).ConfigureAwait(false);
        if (!decision.IsAllowed)
        {
            return [];
        }

        var colAccess = decision.GetEffectiveColumnAccess(spine.ColumnName, spineMeta);
        if (colAccess != ColumnAccessLevel.Clear)
        {
            return [];
        }

        var sql = $"SELECT DISTINCT DATE_TRUNC('{effectiveGrain}', {SemanticSqlColumnQualifier.QuoteIdentifier(spine.ColumnName)}) AS \"spine_time\" " +
                  $"FROM {SemanticSqlColumnQualifier.QuoteIdentifier(spineMeta.Identifier.Domain)}.{SemanticSqlColumnQualifier.QuoteIdentifier(spineMeta.Identifier.Schema)}.{SemanticSqlColumnQualifier.QuoteIdentifier(spineMeta.Identifier.TableName)}";
        var res = await _sqlExecutionService!.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(sql, DataSourceName: spineMeta.Identifier.Domain, Transport: SqlTransports.WebSql, PlannedTableRead: true),
            principal,
            tenantId,
            ct).ConfigureAwait(false);

        return res.Rows
            .Select(r => r.TryGetValue("spine_time", out var v) ? v : r.Values.FirstOrDefault())
            .Where(v => v is not null)
            .Cast<object>()
            .ToList();
    }

    private static void AddProjectedTargetsFromBindings(
        SemanticMetricEvaluationStep step,
        DateTimeOffset srcDto,
        string effectiveGrain,
        List<(DateTimeOffset Time, object Value)> targets)
    {
        void AddFromBinding(SemanticMetricInputBinding? b)
        {
            if (b is null || string.IsNullOrWhiteSpace(b.OffsetWindow))
            {
                return;
            }

            if (SemanticTimeGrainHelper.TryParseWindowSpec(b.OffsetWindow, out int count, out var unit))
            {
                // Project forward by +count units to discover target periods whose shifted lookup lands on srcDto.
                var targetDto = SemanticTimeGrainHelper.ShiftByOffset(srcDto, -count, unit, effectiveGrain);
                var formatted = SemanticTimeGrainHelper.FormatCanonicalTemporalKey(targetDto, effectiveGrain);
                if (formatted is not null)
                {
                    targets.Add((targetDto, formatted));
                }
            }
        }

        AddFromBinding(step.NumeratorBinding);
        AddFromBinding(step.DenominatorBinding);
        if (step.InputBindings is not null)
        {
            foreach (var b in step.InputBindings.Values)
            {
                AddFromBinding(b);
            }
        }
    }

    private static string BuildCanonicalPartitionKey(IReadOnlyDictionary<string, object?> key, List<string> partitionDims) =>
        partitionDims.Count == 0
            ? string.Empty
            : string.Join("\u001f", partitionDims.Select(d =>
                key.TryGetValue(d, out var v) && v is not null
                    ? Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty
                    : "\0"));

    private static void FlattenAndConjuncts(Expression expr, List<Expression> target)
    {
        while (expr is ParenthesizedExpression p) expr = p.Expression;
        if (expr is BinaryExpression { Operator: BinaryOperator.And } and)
        {
            FlattenAndConjuncts(and.Left, target);
            FlattenAndConjuncts(and.Right, target);
            return;
        }

        target.Add(expr);
    }

    private static Expression CombineWithAnd(List<Expression> conjuncts)
    {
        var current = conjuncts[0];
        for (int i = 1; i < conjuncts.Count; i++)
        {
            current = new BinaryExpression(current, BinaryOperator.And, conjuncts[i]);
        }

        return current;
    }

    private static void CollectColumnReferences(Expression expr, HashSet<string> cols)
    {
        switch (expr)
        {
            case ColumnReference col:
                if (!col.Name.SimpleName.StartsWith("__param_", StringComparison.OrdinalIgnoreCase))
                {
                    cols.Add(col.Name.SimpleName);
                }

                break;
            case ParenthesizedExpression p:
                CollectColumnReferences(p.Expression, cols);
                break;
            case UnaryExpression u:
                CollectColumnReferences(u.Operand, cols);
                break;
            case BinaryExpression b:
                CollectColumnReferences(b.Left, cols);
                CollectColumnReferences(b.Right, cols);
                break;
            case InListExpression il:
                CollectColumnReferences(il.Operand, cols);
                foreach (var it in il.Items) CollectColumnReferences(it, cols);
                break;
            case BetweenExpression bt:
                CollectColumnReferences(bt.Operand, cols);
                CollectColumnReferences(bt.Lower, cols);
                CollectColumnReferences(bt.Upper, cols);
                break;
            case LikeExpression lk:
                CollectColumnReferences(lk.Operand, cols);
                CollectColumnReferences(lk.Pattern, cols);
                break;
            case FunctionCallExpression fn:
                foreach (var a in fn.Arguments) CollectColumnReferences(a, cols);
                break;
            case CastExpression c:
                CollectColumnReferences(c.Operand, cols);
                break;
        }
    }
}
