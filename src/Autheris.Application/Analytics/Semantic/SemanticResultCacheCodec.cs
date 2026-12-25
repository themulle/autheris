namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

/// <summary>
/// Eligibility decision, canonical cache key builder, and lossless result codec for semantic layer participation
/// in the shared <see cref="IWebSqlResultCache"/>.
/// </summary>
internal static partial class SemanticResultCacheCodec
{
    private const string KeyVersion = "autheris.semantic.result-cache.v2";

    private const byte TagNull = 0;
    private const byte TagString = 1;
    private const byte TagBool = 2;
    private const byte TagInt32 = 3;
    private const byte TagInt64 = 4;
    private const byte TagInt16 = 5;
    private const byte TagByte = 6;
    private const byte TagSByte = 7;
    private const byte TagUInt32 = 8;
    private const byte TagUInt64 = 9;
    private const byte TagUInt16 = 10;
    private const byte TagDecimal = 11;
    private const byte TagDouble = 12;
    private const byte TagSingle = 13;
    private const byte TagDateTime = 14;
    private const byte TagDateTimeOffset = 15;
    private const byte TagDateOnly = 16;
    private const byte TagTimeOnly = 17;
    private const byte TagTimeSpan = 18;
    private const byte TagGuid = 19;
    private const byte TagBytes = 20;
    private const byte TagStructInt = 22;

    internal sealed class SemanticCachePlan(
        WebSqlResultCacheRequest request,
        TimeSpan ttl,
        string primaryDataSource)
    {
        public WebSqlResultCacheRequest Request { get; } = request;

        public TimeSpan Ttl { get; } = ttl;

        public string PrimaryDataSource { get; } = primaryDataSource;

        public WebSqlResultCacheKey? Key { get; set; }

        public string? IneligibleReason { get; set; }

        public bool Bypass => Request.IsBypassBehavior;

        public TimeSpan? EffectiveMaxAge => Request.ResolveEffectiveMaxAge(Ttl);
    }

    internal static SemanticCachePlan? Plan(
        WebSqlResultCacheRequest? participation,
        IWebSqlResultCache? cache,
        GatewayOptions gatewayOptions,
        AnalyticsOptions analyticsOptions,
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allInvolvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<SemanticMetricQueryService.PreparedFilterGroup> preparedGroups,
        string catalogVersion,
        int? metricOrMeasureMinGroupSize,
        bool anyMetricConsent)
    {
        if (participation is null || cache is null || !cache.Limits.Enabled || preparedGroups.Count == 0)
        {
            return null;
        }

        var orderedModels = allInvolvedModels
            .OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (orderedModels.Count == 0)
        {
            return null;
        }

        var resolvedSources = new List<(DbtSemanticModel Model, TableMetadata Table, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)>(orderedModels.Count);
        int minTtlSeconds = int.MaxValue;

        static bool TryResolveConnection(
            GatewayOptions gw,
            TableMetadata table,
            out string logicalSource,
            out string connectionKey,
            out DataSourceConnectionOptions connOptions,
            out int ttlSeconds)
        {
            logicalSource = DataSourceAllowlistGuard.LogicalDataSource(table);
            var key = SqlDataSourceResolver.ResolveConnectionKey(gw, logicalSource);
            if (key is null && !string.Equals(table.Identifier.Domain, logicalSource, StringComparison.OrdinalIgnoreCase))
            {
                key = SqlDataSourceResolver.ResolveConnectionKey(gw, table.Identifier.Domain);
            }

            if (key is null || !gw.DataSources.Connections.TryGetValue(key, out var resolvedConn))
            {
                connOptions = null!;
                connectionKey = string.Empty;
                ttlSeconds = 0;
                return false;
            }

            connOptions = resolvedConn;

            connectionKey = key;
            ttlSeconds = Math.Clamp(connOptions.ResultCacheTtlSeconds, 0, WebSqlOptions.ResultCacheHardMaxTtlSeconds);
            return ttlSeconds > 0;
        }

        foreach (var model in orderedModels)
        {
            if (!resolvedTables.TryGetValue(model.Name, out var table) ||
                !TryResolveConnection(gatewayOptions, table, out var logicalSource, out var connectionKey, out var connOptions, out var ttlSeconds))
            {
                return null;
            }

            if (ttlSeconds < minTtlSeconds)
            {
                minTtlSeconds = ttlSeconds;
            }

            resolvedSources.Add((model, table, logicalSource, connectionKey, connOptions));
        }

        var selectedMetricViews = new List<(MetricViewCandidate Candidate, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)>();
        var seenMvIds = new HashSet<TableIdentifier>();
        foreach (var pg in preparedGroups)
        {
            if (pg.QueryPlan.SelectedMetricView is not { } mv || !seenMvIds.Add(mv.Table.Identifier))
            {
                continue;
            }

            if (!TryResolveConnection(gatewayOptions, mv.Table, out var mvLogical, out var mvConnKey, out var mvConnOpts, out var mvTtl))
            {
                return null;
            }

            if (mvTtl < minTtlSeconds)
            {
                minTtlSeconds = mvTtl;
            }

            selectedMetricViews.Add((mv, mvLogical, mvConnKey, mvConnOpts));
        }

        var anchorTable = resolvedTables[anchorModel.Name];
        var primaryDataSource = DataSourceAllowlistGuard.LogicalDataSource(anchorTable);
        var plan = new SemanticCachePlan(participation, TimeSpan.FromSeconds(minTtlSeconds), primaryDataSource);

        if (EvaluateEligibility(resolvedSources, selectedMetricViews, principal, evalPlan, preparedGroups, tableDecisions) is { } ineligibleReason)
        {
            plan.IneligibleReason = ineligibleReason;
            return plan;
        }

        if (!TryBuildKey(
            resolvedSources,
            selectedMetricViews,
            analyticsOptions,
            principal,
            participation,
            request,
            anchorModel,
            tableDecisions,
            evalPlan,
            preparedGroups,
            catalogVersion,
            metricOrMeasureMinGroupSize,
            anyMetricConsent,
            out var key))
        {
            plan.IneligibleReason = WebSqlResultCacheReasons.UnkeyableValue;
            return plan;
        }

        plan.Key = key;
        return plan;
    }

    private static string? EvaluateEligibility(
        IReadOnlyList<(DbtSemanticModel Model, TableMetadata Table, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)> sources,
        IReadOnlyList<(MetricViewCandidate Candidate, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)> selectedMetricViews,
        ClaimsPrincipal principal,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<SemanticMetricQueryService.PreparedFilterGroup> preparedGroups,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions)
    {
        foreach (var group in preparedGroups)
        {
            if (string.Equals(group.Backend.EnforcementMode, SemanticEnforcementMode.BackendNative, StringComparison.OrdinalIgnoreCase))
            {
                return WebSqlResultCacheReasons.DelegatedSource;
            }
        }

        var userSid = principal.GetUserSid()?.Value;
        var principalKey = GovernancePolicyFactory.ComputePrincipalCacheKey(principal);
        if (string.IsNullOrWhiteSpace(userSid) || string.IsNullOrEmpty(principalKey))
        {
            return WebSqlResultCacheReasons.CallerNotBindable;
        }

        foreach (var (_, table, _, _, connOptions) in sources)
        {
            if (CheckTableEligibility(table, connOptions) is { } tableReason)
            {
                return tableReason;
            }
        }

        foreach (var (mv, _, _, mvConnOptions) in selectedMetricViews)
        {
            if (CheckTableEligibility(mv.Table, mvConnOptions) is { } mvReason)
            {
                return mvReason;
            }
        }

        static string? CheckTableEligibility(TableMetadata table, DataSourceConnectionOptions connOptions)
        {
            if (connOptions.Databricks?.Auth.Mode == DatabricksAuthMode.OAuthObo)
            {
                return WebSqlResultCacheReasons.PerUserCredentials;
            }

            if (connOptions.EnforcementMode != EnforcementMode.AutherisEnforced ||
                table.IsDelegatedSource ||
                table.DataSourceType is DataSourceType.HttpDeclarative or DataSourceType.HttpPlugin)
            {
                return WebSqlResultCacheReasons.DelegatedSource;
            }

            if (connOptions.ResultCacheTables is { Count: > 0 } allowed)
            {
                var qualified = table.Identifier.ToQualifiedName();
                bool listed = false;
                foreach (var entry in allowed)
                {
                    if (!string.IsNullOrWhiteSpace(entry) &&
                        string.Equals(entry.Trim(), qualified, StringComparison.OrdinalIgnoreCase))
                    {
                        listed = true;
                        break;
                    }
                }

                if (!listed)
                {
                    return WebSqlResultCacheReasons.TableNotListed;
                }
            }

            return null;
        }

        foreach (var group in preparedGroups)
        {
            if (!string.IsNullOrWhiteSpace(group.QueryPlan.Where?.SqlPredicate) &&
                SqlFunctionVolatility.ContainsVolatileToken(group.QueryPlan.Where.SqlPredicate))
            {
                return WebSqlResultCacheReasons.VolatileFunction;
            }

            foreach (var rawFilter in group.Group.RawFilters)
            {
                if (!string.IsNullOrWhiteSpace(rawFilter) &&
                    SqlFunctionVolatility.ContainsVolatileToken(rawFilter))
                {
                    return WebSqlResultCacheReasons.VolatileFunction;
                }
            }
        }

        foreach (var metric in evalPlan.AllDependencyMetrics.Values)
        {
            if (!string.IsNullOrWhiteSpace(metric.Filter) &&
                SqlFunctionVolatility.ContainsVolatileToken(metric.Filter))
            {
                return WebSqlResultCacheReasons.VolatileFunction;
            }
        }

        // the measure expressions and the row filter of each decision are part of the computed number like the filters are
        foreach (var measure in evalPlan.AllRequiredMeasures.Values)
        {
            if (!string.IsNullOrWhiteSpace(measure.Measure.Expr) && SqlFunctionVolatility.ContainsVolatileToken(measure.Measure.Expr))
            {
                return WebSqlResultCacheReasons.VolatileFunction;
            }
        }

        foreach (var decision in tableDecisions.Values)
        {
            if (!string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql) && SqlFunctionVolatility.ContainsVolatileToken(decision.CombinedRowFilterSql))
            {
                return WebSqlResultCacheReasons.VolatileFunction;
            }
        }

        return null;
    }

    private static bool TryBuildKey(
        IReadOnlyList<(DbtSemanticModel Model, TableMetadata Table, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)> sources,
        IReadOnlyList<(MetricViewCandidate Candidate, string LogicalSource, string ConnectionKey, DataSourceConnectionOptions Options)> selectedMetricViews,
        AnalyticsOptions analyticsOptions,
        ClaimsPrincipal principal,
        WebSqlResultCacheRequest participation,
        MetricQueryRequest request,
        DbtSemanticModel anchorModel,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<SemanticMetricQueryService.PreparedFilterGroup> preparedGroups,
        string catalogVersion,
        int? metricOrMeasureMinGroupSize,
        bool anyMetricConsent,
        out WebSqlResultCacheKey key)
    {
        key = null!;
        try
        {
            var userSid = principal.GetUserSid()?.Value;
            var principalKey = GovernancePolicyFactory.ComputePrincipalCacheKey(principal);
            if (string.IsNullOrWhiteSpace(userSid) || string.IsNullOrEmpty(principalKey))
            {
                return false;
            }

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var writer = new KeyWriter(hash);
            writer.Str(KeyVersion);
            writer.Str(userSid);
            writer.Str(principalKey);
            writer.Str(participation.Format);

            // Include effective limits and privacy settings that alter execution results.
            int? scopeMaxRows = ScopeQueryExecutionGuard.TryGetCurrent(out var scopeLease) ? scopeLease.MaxResultRows : null;
            writer.Int(scopeMaxRows ?? -1);
            writer.Int(analyticsOptions.Privacy.DefaultMinGroupSize);
            writer.Int((int)analyticsOptions.Privacy.SuppressionMode);
            writer.Int(analyticsOptions.Privacy.ExposeSuppressedGroupsCount ? 1 : 0);
            writer.Int(analyticsOptions.Privacy.RestrictNegatedFilters ? 1 : 0);
            writer.Int(analyticsOptions.Aggregation.MaxGroups);

            // Include semantic catalog manifest version and query shape.
            writer.Str(catalogVersion);
            writer.Str(anchorModel.Name);
            writer.Str(request.PreferredBackend);
            writer.Int(anyMetricConsent ? 1 : 0);
            writer.Str(request.TimeGranularity);
            writer.Int(request.Limit ?? -1);
            writer.Int(metricOrMeasureMinGroupSize ?? -1);
            writer.Int(request.SmallGroupStrategyOverride.HasValue ? (int)request.SmallGroupStrategyOverride.Value : -1);

            var groupByDims = request.GroupBy ?? Array.Empty<string>();
            writer.Int(groupByDims.Count);
            foreach (var dim in groupByDims)
            {
                writer.Str(dim);
            }

            writer.Int(request.OrderBy?.Count ?? 0);
            if (request.OrderBy is not null)
            {
                foreach (var order in request.OrderBy)
                {
                    writer.Str(order.Column);
                    writer.Int(order.Descending ? 1 : 0);
                }
            }

            // Requested and dependency metric definitions (detects catalog/expression changes even without version bump).
            var orderedRequested = request.Metrics.OrderBy(m => m, StringComparer.OrdinalIgnoreCase).ToList();
            writer.Int(orderedRequested.Count);
            foreach (var metricName in orderedRequested)
            {
                writer.Str(metricName);
            }

            var orderedAllMetrics = evalPlan.AllDependencyMetrics.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
            writer.Int(orderedAllMetrics.Count);
            foreach (var (_, metric) in orderedAllMetrics)
            {
                writer.Str(metric.Name);
                writer.Str(metric.Type);
                writer.Str(metric.Filter);
                writer.Str(metric.TypeParams);
                writer.Str(metric.Version);
                writer.Int(metric.MinGroupSize ?? -1);
                writer.Str(metric.AggregationParams?.SemanticModel);
                writer.Str(metric.AggregationParams?.Aggregation);
                writer.Str(metric.AggregationParams?.Expr);
                writer.Int(metric.Measures.Count);
                foreach (var m in metric.Measures)
                {
                    writer.Str(m);
                }
            }

            // Prepared filter groups (filter-scoped execution units, resolved predicates, joins, and backends).
            writer.Int(preparedGroups.Count);
            foreach (var pg in preparedGroups)
            {
                writer.Str(pg.Group.FilterKey);
                writer.Str(pg.Backend.BackendName);
                writer.Str(pg.Backend.EnforcementMode);
                writer.Str(pg.QueryPlan.AnchorModel.Name);
                writer.Int(pg.QueryPlan.Limit ?? -1);

                writer.Int(pg.Group.RawFilters.Count);
                foreach (var rf in pg.Group.RawFilters)
                {
                    writer.Str(rf);
                }

                writer.Int(pg.Group.Units.Count);
                foreach (var unit in pg.Group.Units)
                {
                    writer.Str(unit.SlotKey);
                    writer.Str(unit.MeasureAlias);
                    writer.Str(unit.OwnerModel.Name);
                    writer.Str(unit.Measure.Name);
                    writer.Str(unit.Measure.Aggregation);
                    writer.Str(unit.Measure.Expr);
                    writer.Int(unit.Measure.MinGroupSize ?? -1);
                    writer.Str(unit.SourceMetric?.Name);
                }

                if (!WriteFilterClause(writer, pg.QueryPlan.Where) || !WriteParameterDictionary(writer, pg.QueryPlan.Parameters))
                {
                    return false;
                }

                writer.Int(pg.QueryPlan.Joins.Count);
                foreach (var join in pg.QueryPlan.Joins)
                {
                    writer.Str(join.LeftModel);
                    writer.Str(join.RightModel);
                    writer.Str(join.EntityName);
                    writer.Str(join.LeftColumn);
                    writer.Str(join.RightColumn);
                    writer.Str(join.JoinType);
                }

                var orderedDimToModel = pg.QueryPlan.DimensionToModel.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
                writer.Int(orderedDimToModel.Count);
                foreach (var (dim, modelName) in orderedDimToModel)
                {
                    writer.Str(dim);
                    writer.Str(modelName);
                }
            }

            // Evaluation plan steps (ratio/derived/cumulative expressions and slot bindings).
            writer.Int(evalPlan.Evaluations.Count);
            foreach (var step in evalPlan.Evaluations)
            {
                writer.Str(step.TargetKey);
                writer.Int((int)step.Kind);
                writer.Str(step.Metric.Name);
                writer.Str(step.SourceSlotKey);
                writer.Str(step.NumeratorSlotKey);
                writer.Str(step.DenominatorSlotKey);
                if (step.AliasToSlotKey is { Count: > 0 } aliases)
                {
                    var sortedAliases = aliases.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
                    writer.Int(sortedAliases.Count);
                    foreach (var (alias, slot) in sortedAliases)
                    {
                        writer.Str(alias);
                        writer.Str(slot);
                    }
                }
                else
                {
                    writer.Int(0);
                }
            }

            // Per involved model/table: connection fingerprint, table schema/mask metadata, and live TableAccessDecision.
            var accessedTables = new List<TableIdentifier>(sources.Count);
            var seenTables = new HashSet<TableIdentifier>();
            writer.Int(sources.Count);
            foreach (var (model, table, logicalSource, connectionKey, connOptions) in sources)
            {
                if (seenTables.Add(table.Identifier))
                {
                    accessedTables.Add(table.Identifier);
                }

                writer.Str(model.Name);
                writer.Str(model.NodeRelation);
                writer.Str(logicalSource.ToLowerInvariant());
                writer.Str(connectionKey);
                writer.Str(ComputeConnectionFingerprint(connOptions));

                if (!tableDecisions.TryGetValue(model.Name, out var decision))
                {
                    return false;
                }

                if (!WriteTableAndDecisionFingerprint(writer, table, decision))
                {
                    return false;
                }
            }

            writer.Int(selectedMetricViews.Count);
            foreach (var (mv, mvLogical, mvConnKey, mvConnOptions) in selectedMetricViews.OrderBy(x => x.Candidate.Table.Identifier.ToString(), StringComparer.Ordinal))
            {
                if (seenTables.Add(mv.Table.Identifier))
                {
                    accessedTables.Add(mv.Table.Identifier);
                }

                writer.Str(mv.Table.Identifier.ToString());
                writer.Str(mvLogical.ToLowerInvariant());
                writer.Str(mvConnKey);
                writer.Str(ComputeConnectionFingerprint(mvConnOptions));

                if (mv.Decision is not { } mvDecision || !WriteTableAndDecisionFingerprint(writer, mv.Table, mvDecision))
                {
                    return false;
                }
            }

            key = new WebSqlResultCacheKey(
                Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(),
                userSid,
                accessedTables);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            key = null!;
            return false;
        }
    }

    private static bool WriteFilterClause(KeyWriter writer, TableFilterClause? where)
    {
        if (where is null)
        {
            writer.Int(0);
            return true;
        }

        writer.Int(1);
        writer.Str(where.SqlPredicate);
        var refs = where.ReferencedColumns.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(refs.Count);
        foreach (var r in refs)
        {
            writer.Str(r);
        }

        if (where.ConstrainedColumns is { } constrained)
        {
            var sorted = constrained.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
            writer.Int(sorted.Count);
            foreach (var c in sorted)
            {
                writer.Str(c);
            }
        }
        else
        {
            writer.Int(-1);
        }

        return WriteParameterDictionary(writer, where.Parameters);
    }

    private static bool WriteTableAndDecisionFingerprint(KeyWriter writer, TableMetadata table, TableAccessDecision decision)
    {
        writer.Str(table.Identifier.ToString());
        writer.Int((int)table.DataSourceType);
        writer.Int((int)table.Table.ObjectKind);
        writer.Int((int)table.EnforcementMode);
        writer.Int(table.EffectiveMinGroupSize ?? -1);
        writer.Int(table.EffectiveNonPersonal ? 1 : 0);
        writer.Int(table.EffectiveSmallGroupStrategy.HasValue ? (int)table.EffectiveSmallGroupStrategy.Value : -1);

        var sortedCols = table.Columns.OrderBy(c => c.ColumnName, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(sortedCols.Count);
        foreach (var col in sortedCols)
        {
            writer.Str(col.ColumnName);
            writer.Str(col.DataType);
            writer.Int(col.Role.HasValue ? (int)col.Role.Value : -1);
            writer.Int((int)decision.GetColumnAccess(col.ColumnName));
            writer.Int((int)decision.GetEffectiveColumnAccess(col.ColumnName, table));
        }

        var sortedMaskRules = table.ColumnMaskingRules.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(sortedMaskRules.Count);
        foreach (var (colName, rule) in sortedMaskRules)
        {
            writer.Str(colName);
            writer.Str(rule.RuleType);
            writer.Str(rule.PatternOrFormat);
            writer.Str(rule.Replacement);
            writer.Str(rule.HmacKeyId);
            writer.Str(rule.Mode);
        }

        var sortedMaskOverrides = table.ColumnMaskOverrides.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(sortedMaskOverrides.Count);
        foreach (var (colName, overrides) in sortedMaskOverrides)
        {
            writer.Str(colName);
            var ordered = overrides
                .OrderBy(o => o.Scope, StringComparer.OrdinalIgnoreCase)
                .ThenBy(o => o.Code, StringComparer.OrdinalIgnoreCase)
                .ThenBy(o => o.MaskFunction)
                .ToList();
            writer.Int(ordered.Count);
            foreach (var ov in ordered)
            {
                writer.Str(ov.Scope);
                writer.Str(ov.Code);
                writer.Int((int)ov.MaskFunction);
                writer.Str(ov.ParamsJson);
                writer.Str(ov.KeyRef);
            }
        }

        var sortedClassifications = table.ColumnClassifications.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(sortedClassifications.Count);
        foreach (var (colName, list) in sortedClassifications)
        {
            writer.Str(colName);
            var ordered = list
                .OrderBy(c => c.Scope, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.Code, StringComparer.OrdinalIgnoreCase)
                .ToList();
            writer.Int(ordered.Count);
            foreach (var c in ordered)
            {
                writer.Str(c.Scope);
                writer.Str(c.Code);
            }
        }

        // Decision-level row filters, column access, virtual filters, caller attributes, epochs, and masks.
        // Never read the fail-closed virtual filter text projection directly; rely on CombinedRowFilterSql,
        // typed RowPolicy/MandatoryRowPolicy fingerprints, bound parameters, and explicit virtual filter bindings.
        if (decision.CallerAttributes is { Count: > 0 } && decision.MandatoryRowPolicy is null)
        {
            return false;
        }

        writer.Int(decision.IsAllowed ? 1 : 0);
        writer.Int(decision.HasUnconstrainedColumnAllow ? 1 : 0);
        writer.Str(decision.CombinedRowFilterSql);
        writer.Str(decision.RowPolicy?.Fingerprint);
        writer.Str(decision.MandatoryRowPolicy?.Fingerprint);
        writer.Str(decision.ColumnMasks?.Fingerprint);
        writer.Long(decision.CatalogEpoch ?? -1);
        writer.Long(decision.PolicyEpoch);

        if (decision.AppliedVirtualFilters is { Count: > 0 } vfs)
        {
            var sortedVfs = vfs.OrderBy(v => v, StringComparer.OrdinalIgnoreCase).ToList();
            writer.Int(sortedVfs.Count);
            foreach (var vf in sortedVfs)
            {
                writer.Str(vf);
            }
        }
        else
        {
            writer.Int(0);
        }

        if (decision.AppliedVirtualFilterBindings is { Count: > 0 } bindings)
        {
            var sortedBindings = bindings
                .OrderBy(b => b.Key.FilterId)
                .ThenBy(b => b.Key.SnapshotGeneration)
                .ToList();
            writer.Int(sortedBindings.Count);
            foreach (var binding in sortedBindings)
            {
                writer.Str(binding.Key.FilterId.ToString("N"));
                writer.Str(binding.Key.FilterDefinitionHash);
                writer.Str(binding.Key.BindingHash);
                writer.Long(binding.Key.SnapshotGeneration);
            }
        }
        else
        {
            writer.Int(0);
        }

        if (decision.CallerAttributes is { Count: > 0 } callerAttrs)
        {
            var sortedAttrs = callerAttrs
                .OrderBy(a => a.Id, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.Outcome, StringComparer.OrdinalIgnoreCase)
                .ThenBy(a => a.Reason, StringComparer.OrdinalIgnoreCase)
                .ToList();
            writer.Int(sortedAttrs.Count);
            foreach (var attr in sortedAttrs)
            {
                writer.Str(attr.Id);
                writer.Str(attr.Outcome);
                writer.Str(attr.Reason);
            }
        }
        else
        {
            writer.Int(0);
        }

        if (decision.MandatoryRowPolicy is { } mandatoryPolicy)
        {
            if (!WriteParameterDictionary(writer, mandatoryPolicy.Project().Parameters))
            {
                return false;
            }
        }
        else
        {
            writer.Int(0);
        }

        if (decision.RowDependentColumns is { Count: > 0 } rowDep)
        {
            var sortedDep = rowDep.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
            writer.Int(sortedDep.Count);
            foreach (var col in sortedDep)
            {
                writer.Str(col);
            }
        }
        else
        {
            writer.Int(0);
        }

        var sortedColumnAccess = decision.ColumnAccess.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToList();
        writer.Int(sortedColumnAccess.Count);
        foreach (var (colName, level) in sortedColumnAccess)
        {
            writer.Str(colName);
            writer.Int((int)level);
        }

        var sortedMaskedAudit = decision.MaskedColumnsAudit
            .OrderBy(m => m.Column, StringComparer.OrdinalIgnoreCase)
            .ThenBy(m => m.MaskFunction, StringComparer.OrdinalIgnoreCase)
            .ThenBy(m => m.KeyRef, StringComparer.OrdinalIgnoreCase)
            .ToList();
        writer.Int(sortedMaskedAudit.Count);
        foreach (var entry in sortedMaskedAudit)
        {
            writer.Str(entry.Column);
            writer.Str(entry.MaskFunction);
            writer.Str(entry.KeyRef);
        }

        return WriteParameterDictionary(writer, decision.RowFilterParameters);
    }

    private static bool WriteParameterDictionary(KeyWriter writer, IReadOnlyDictionary<string, object?>? parameters)
    {
        if (parameters is not { Count: > 0 })
        {
            writer.Int(0);
            return true;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sorted = new List<KeyValuePair<string, object?>>(parameters.Count);
        foreach (var pair in parameters)
        {
            if (pair.Key is null || !seen.Add(pair.Key))
            {
                return false;
            }

            sorted.Add(pair);
        }

        sorted.Sort(static (a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Key, b.Key));
        writer.Int(sorted.Count);
        foreach (var (k, v) in sorted)
        {
            writer.Str(k.ToLowerInvariant());
            if (!writer.Value(v))
            {
                return false;
            }
        }

        return true;
    }

    private static string ComputeConnectionFingerprint(DataSourceConnectionOptions connOptions)
    {
        var db = connOptions.Databricks;
        var windowsAuth = connOptions.WindowsAuth is { } w ? JsonSerializer.Serialize(w) : string.Empty;
        var text = string.Join(
            '\u001f',
            connOptions.Provider,
            connOptions.ConnectionString,
            connOptions.ServerName,
            connOptions.ReadUncommitted ? "1" : "0",
            db?.Host,
            db?.WarehouseId,
            db?.Catalog,
            db?.Auth.Mode.ToString(),
            db?.Auth.ClientId,
            windowsAuth);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    private sealed class KeyWriter(IncrementalHash hash)
    {
        private readonly byte[] _scratch = new byte[16];

        public void Str(string? value)
        {
            if (value is null)
            {
                Raw(TagNull, []);
                return;
            }

            Raw(TagString, Encoding.UTF8.GetBytes(value));
        }

        public void Int(int value)
        {
            BinaryPrimitives.WriteInt64LittleEndian(_scratch, value);
            Raw(TagStructInt, _scratch.AsSpan(0, 8));
        }

        public void Long(long value)
        {
            BinaryPrimitives.WriteInt64LittleEndian(_scratch, value);
            Raw(TagStructInt, _scratch.AsSpan(0, 8));
        }

        public bool Value(object? value)
        {
            switch (value)
            {
                case null:
                    Raw(TagNull, []);
                    return true;
                case PolicyValue policy:
                    return policy.Value is not PolicyValue && Value(policy.Value);
                case string s:
                    Raw(TagString, Encoding.UTF8.GetBytes(s));
                    return true;
                case bool b:
                    _scratch[0] = b ? (byte)1 : (byte)0;
                    Raw(TagBool, _scratch.AsSpan(0, 1));
                    return true;
                case int i:
                    return Fixed(TagInt32, i);
                case long l:
                    return Fixed(TagInt64, l);
                case short sh:
                    return Fixed(TagInt16, sh);
                case byte by:
                    return Fixed(TagByte, by);
                case sbyte sb:
                    return Fixed(TagSByte, sb);
                case uint ui:
                    return Fixed(TagUInt32, ui);
                case ulong ul:
                    return Fixed(TagUInt64, unchecked((long)ul));
                case ushort us:
                    return Fixed(TagUInt16, us);
                case decimal d:
                    var bits = decimal.GetBits(d);
                    for (var n = 0; n < 4; n++)
                    {
                        BinaryPrimitives.WriteInt32LittleEndian(_scratch.AsSpan(n * 4), bits[n]);
                    }

                    Raw(TagDecimal, _scratch.AsSpan(0, 16));
                    return true;
                case double dbl:
                    return Fixed(TagDouble, BitConverter.DoubleToInt64Bits(dbl));
                case float f:
                    return Fixed(TagSingle, BitConverter.SingleToInt32Bits(f));
                case DateTime dt:
                    BinaryPrimitives.WriteInt64LittleEndian(_scratch, dt.Ticks);
                    BinaryPrimitives.WriteInt64LittleEndian(_scratch.AsSpan(8), (long)dt.Kind);
                    Raw(TagDateTime, _scratch.AsSpan(0, 16));
                    return true;
                case DateTimeOffset dto:
                    BinaryPrimitives.WriteInt64LittleEndian(_scratch, dto.UtcTicks);
                    BinaryPrimitives.WriteInt64LittleEndian(_scratch.AsSpan(8), dto.Offset.Ticks);
                    Raw(TagDateTimeOffset, _scratch.AsSpan(0, 16));
                    return true;
                case DateOnly date:
                    return Fixed(TagDateOnly, date.DayNumber);
                case TimeOnly time:
                    return Fixed(TagTimeOnly, time.Ticks);
                case TimeSpan span:
                    return Fixed(TagTimeSpan, span.Ticks);
                case Guid guid:
                    guid.TryWriteBytes(_scratch);
                    Raw(TagGuid, _scratch.AsSpan(0, 16));
                    return true;
                case byte[] bytes:
                    Raw(TagBytes, bytes);
                    return true;
                default:
                    return false;
            }
        }

        private void Raw(byte tag, ReadOnlySpan<byte> payload)
        {
            Span<byte> header = stackalloc byte[5];
            header[0] = tag;
            BinaryPrimitives.WriteInt32LittleEndian(header[1..], payload.Length);
            hash.AppendData(header);
            hash.AppendData(payload);
        }

        private bool Fixed(byte tag, long value)
        {
            BinaryPrimitives.WriteInt64LittleEndian(_scratch, value);
            Raw(tag, _scratch.AsSpan(0, 8));
            return true;
        }
    }
}
