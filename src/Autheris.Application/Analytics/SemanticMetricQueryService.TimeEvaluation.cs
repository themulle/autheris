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
    private async Task<IReadOnlyList<AggregationGroupRow>> AugmentWithTimeSpineOrOffsetTargetsAsync(
        IReadOnlyList<AggregationGroupRow> groups,
        ClaimsPrincipal principal,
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
        var timeSpines = await _catalogService.ListTimeSpinesAsync(ct).ConfigureAwait(false);
        if (timeSpines.Count > 0 && _sqlExecutionService is not null)
        {
            var spineTimes = await TryLoadAuthorizedTimeSpineAsync(
                timeSpines,
                effectiveGrain,
                principal,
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
                if (SemanticTimeConditionRules.ApplyPostTimeWhereFilter([probeRow], postTimeWhereAst, parameters, groupBy, involvedModels).Count > 0)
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

        var secCtx = SecurityPrincipalContext.FromPrincipal(principal);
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
}
