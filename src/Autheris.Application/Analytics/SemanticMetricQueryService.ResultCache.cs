namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Common;
using Autheris.Application.Policy;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

public sealed partial class SemanticMetricQueryService
{
    private GatewayOptions CurrentGatewayOptions =>
        _gatewayOptionsMonitor?.CurrentValue ?? _gatewayOptions ?? new GatewayOptions();

    /// <summary>
    /// An answer from the result cache ran no statement, so the table entries and the usage facts the statement would have written are
    /// written here: one per source table, the delivered rows attached once.
    /// </summary>
    private async Task RecordCachedReadAsync(
        bool servedFromCache,
        Sid userSid,
        IReadOnlyDictionary<string, TableMetadata> tables,
        IReadOnlyDictionary<string, TableAccessDecision> decisions,
        long rows,
        CancellationToken ct)
    {
        if (!servedFromCache)
        {
            return;
        }

        var read = new List<Autheris.Application.Sql.Interfaces.StatementTable>(tables.Count);
        var seen = new HashSet<TableIdentifier>();
        foreach (var (name, meta) in tables)
        {
            if (seen.Add(meta.Identifier))
            {
                decisions.TryGetValue(name, out var decision);
                read.Add(new(meta.Identifier, meta.Table?.SourceName ?? meta.Identifier.Domain, decision?.Grants));
            }
        }

        if (_auditWriter is not null)
        {
            foreach (var entry in StatementTableFacts.BuildAuditEntries(userSid, read, AuditEventTypes.MetricQuery, null, "Metrics", null))
            {
                await GovernedQueryStages.WriteAsync(_auditWriter, entry, AuditTier.Required, ct).ConfigureAwait(false);
            }
        }

        if (_usageRecorder is not null)
        {
            StatementTableFacts.RecordUsage(_usageRecorder, userSid, new(read, rows, RowsMeasured: true, 0, default));
        }
    }

    private SemanticResultCacheCodec.SemanticCachePlan? PlanResultCache(
        ClaimsPrincipal principal,
        MetricQueryRequest request,
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtSemanticModel> allInvolvedModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        SemanticMetricEvaluationPlan evalPlan,
        IReadOnlyList<PreparedFilterGroup> preparedGroups,
        string catalogVersion,
        int? metricOrMeasureMinGroupSize,
        bool anyMetricConsent)
    {
        var plan = SemanticResultCacheCodec.Plan(
            request.ResultCache,
            _resultCache,
            CurrentGatewayOptions,
            _analyticsOptions,
            principal,
            request,
            anchorModel,
            allInvolvedModels,
            resolvedTables,
            tableDecisions,
            evalPlan,
            preparedGroups,
            catalogVersion,
            metricOrMeasureMinGroupSize,
            anyMetricConsent);

        if (plan is { Key: null, IneligibleReason: { } reason })
        {
            ReportResultCache(plan, WebSqlResultCacheStatus.Ineligible, null, reason, recordMetric: true);
        }

        return plan;
    }

    private async Task<(WebSqlResultCacheLookup? Lookup, SemanticBackendResult? HitResult)> LookupResultCacheAsync(
        SemanticResultCacheCodec.SemanticCachePlan? plan,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        CancellationToken ct)
    {
        if (plan?.Key is not { } key || _resultCache is not { } cache)
        {
            return (null, null);
        }

        await EnsureTransportGateAsync(resolvedTables, ct).ConfigureAwait(false);

        WebSqlResultCacheLookup lookup;
        try
        {
            var followerWait = TimeSpan.FromSeconds(Math.Clamp(CurrentGatewayOptions.WebSql.ExecutionTimeoutSeconds, 1, 30));
            lookup = await cache.LookupAsync(key, plan.EffectiveMaxAge, plan.Request.Store, followerWait, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            _logger?.LogDebug("Semantic WebSQL result cache lookup failed ({ExceptionType}); the request runs uncached.", ex.GetType().Name);
            lookup = WebSqlResultCacheLookup.ForUncached(WebSqlResultCacheStatus.Ineligible, WebSqlResultCacheReasons.EpochUnavailable);
        }

        if (lookup.Hit is { } hit)
        {
            if (SemanticResultCacheCodec.TryDecode(hit.Result, out var decoded))
            {
                ReportResultCache(plan, WebSqlResultCacheStatus.Hit, hit.AgeSeconds, null, recordMetric: true);
                return (lookup, decoded);
            }

            lookup.Dispose();
            var fallback = WebSqlResultCacheLookup.ForUncached(WebSqlResultCacheStatus.Miss, WebSqlResultCacheReasons.Incomplete);
            ReportResultCache(plan, WebSqlResultCacheStatus.Miss, null, WebSqlResultCacheReasons.Incomplete, recordMetric: true);
            return (fallback, null);
        }

        if (lookup.Status == WebSqlResultCacheStatus.Ineligible)
        {
            ReportResultCache(plan, WebSqlResultCacheStatus.Ineligible, null, lookup.Reason, recordMetric: true);
        }
        else
        {
            ReportResultCache(plan, plan.Bypass ? WebSqlResultCacheStatus.Bypass : WebSqlResultCacheStatus.Miss, null, lookup.Reason, recordMetric: true);
        }

        return (lookup, null);
    }

    private async Task EnsureTransportGateAsync(IReadOnlyDictionary<string, TableMetadata> resolvedTables, CancellationToken ct)
    {
        if (_transportGate is null)
        {
            return;
        }

        var checkedSources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var table in resolvedTables.Values)
        {
            var source = DataSourceAllowlistGuard.LogicalDataSource(table);
            if (checkedSources.Add(source))
            {
                await _transportGate.EnsureCatalogSourceAsync(source, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task CommitResultCacheAsync(
        SemanticResultCacheCodec.SemanticCachePlan? plan,
        WebSqlResultCacheLookup? lookup,
        SemanticBackendResult backendResult,
        CancellationToken ct)
    {
        if (plan is null || lookup is not { IsFillLeader: true, Key: { } key } || _resultCache is not { } cache || ct.IsCancellationRequested)
        {
            return;
        }

        using var reservation = cache.TryReserve(key);
        if (reservation is null)
        {
            return;
        }

        if (!SemanticResultCacheCodec.TryEncode(backendResult, cache.Limits, reservation, out var cached, out var encodeReason) || cached is null)
        {
            ReportResultCache(plan, plan.Bypass ? WebSqlResultCacheStatus.Bypass : WebSqlResultCacheStatus.Miss, null, encodeReason, recordMetric: false);
            return;
        }

        if (await cache.TryCommitAsync(lookup, cached, plan.Ttl, plan.PrimaryDataSource, TraceContextResolver.GetCurrentTraceId(), ct, reservation).ConfigureAwait(false))
        {
            if (!plan.Bypass && !string.Equals(lookup.Reason, WebSqlResultCacheReasons.MaxAge, StringComparison.Ordinal))
            {
                ReportResultCache(plan, WebSqlResultCacheStatus.Store, null, null, recordMetric: false);
            }

            return;
        }

        var failure = lookup.Reason;
        if (failure == WebSqlResultCacheReasons.GovernanceChanged)
        {
            ReportResultCache(plan, WebSqlResultCacheStatus.Ineligible, null, failure, recordMetric: true);
            return;
        }

        ReportResultCache(plan, plan.Bypass ? WebSqlResultCacheStatus.Bypass : WebSqlResultCacheStatus.Miss, null, failure, recordMetric: false);
    }

    private static void AddResultCacheAuditFields(
        Dictionary<string, object?> details,
        SemanticResultCacheCodec.SemanticCachePlan? plan,
        WebSqlResultCacheLookup? lookup,
        bool servedFromHit)
    {
        if (plan is null)
        {
            return;
        }

        details["resultCacheStore"] = plan.Request.Store;
        if (plan.Request.EffectiveMaxAgeSeconds is { } maxAgeSeconds)
        {
            details["resultCacheMaxAgeSeconds"] = maxAgeSeconds;
        }

        if (lookup is null)
        {
            details["resultCache"] = "ineligible";
            details["resultCacheReason"] = plan.IneligibleReason;
            return;
        }

        if (servedFromHit && lookup.Hit is { } hit)
        {
            details["resultCache"] = "hit";
            details["resultCacheAgeSeconds"] = hit.AgeSeconds;
            details["resultCacheStoredTraceId"] = hit.StoredTraceId;
            return;
        }

        if (lookup.Reason == WebSqlResultCacheReasons.GovernanceChanged || lookup.Status == WebSqlResultCacheStatus.Ineligible)
        {
            details["resultCache"] = "ineligible";
        }
        else if (lookup.Status == WebSqlResultCacheStatus.Bypass || plan.Bypass)
        {
            details["resultCache"] = "bypass";
        }
        else
        {
            details["resultCache"] = "miss";
        }

        if (lookup.Reason is not null)
        {
            details["resultCacheReason"] = lookup.Reason;
        }
    }

    private static void ReportResultCache(
        SemanticResultCacheCodec.SemanticCachePlan plan,
        WebSqlResultCacheStatus status,
        int? ageSeconds,
        string? reason,
        bool recordMetric)
    {
        if (recordMetric)
        {
            WebSqlResultCacheMetrics.RecordRequest(plan.PrimaryDataSource, status, reason);
        }

        try
        {
            plan.Request.OnOutcome?.Invoke(new WebSqlResultCacheOutcome(status, ageSeconds, reason));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Observer belongs to the caller; its failure must not alter the response or cache state.
        }
    }
}
