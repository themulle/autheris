namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine;

public sealed partial class SemanticMetricQueryService
{
    internal static string? NormalizePreferredBackend(string? preferredBackend)
    {
        if (string.IsNullOrWhiteSpace(preferredBackend))
        {
            return null;
        }

        var trimmed = preferredBackend.Trim();
        if (string.Equals(trimmed, "auto", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (string.Equals(trimmed, SemanticBackendKind.SqlEngine, StringComparison.OrdinalIgnoreCase))
        {
            return SemanticBackendKind.SqlEngine;
        }

        if (string.Equals(trimmed, SemanticBackendKind.DatabricksMetricView, StringComparison.OrdinalIgnoreCase))
        {
            return SemanticBackendKind.DatabricksMetricView;
        }

        throw new ArgumentException(
            $"Unsupported semantic backend '{preferredBackend}'. Supported values: '{SemanticBackendKind.SqlEngine}', '{SemanticBackendKind.DatabricksMetricView}', or 'auto'.",
            nameof(preferredBackend));
    }

    private sealed class MetricViewDiscoveryCache
    {
        private readonly Dictionary<string, TableMetadata?> _declaredTargets = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<TableMetadata>> _discoveredByKey = new(StringComparer.OrdinalIgnoreCase);
        private IReadOnlyList<TableMetadata>? _activeMetricViews;
        private bool _activeMetricViewsLoaded;

        public bool TryGetDeclaredTarget(string rawTarget, out TableMetadata? resolved) =>
            _declaredTargets.TryGetValue(rawTarget, out resolved);

        public void SetDeclaredTarget(string rawTarget, TableMetadata? resolved) =>
            _declaredTargets[rawTarget] = resolved;

        public bool TryGetDiscovered(string cacheKey, out List<TableMetadata>? tables) =>
            _discoveredByKey.TryGetValue(cacheKey, out tables);

        public void SetDiscovered(string cacheKey, List<TableMetadata> tables) =>
            _discoveredByKey[cacheKey] = tables;

        public async Task<IReadOnlyList<TableMetadata>> GetOrLoadActiveMetricViewsAsync(
            ITableMetadataRepository repository,
            CancellationToken ct)
        {
            if (_activeMetricViewsLoaded)
            {
                return _activeMetricViews!;
            }

            _activeMetricViews = await LoadAllActiveMetricViewsPagedAsync(repository, ct).ConfigureAwait(false);
            _activeMetricViewsLoaded = true;
            return _activeMetricViews;
        }
    }

    private async Task<IReadOnlyList<MetricViewCandidate>> ResolveMetricViewCandidatesAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        SemanticJoinPlan joinPlan,
        IReadOnlyList<DbtMetric> fgRequestedMetrics,
        IReadOnlyList<DbtMetric> allCatalogMetrics,
        IReadOnlyList<DbtSemanticModel> allModels,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> tableDecisions,
        string? preferredBackend,
        MetricViewDiscoveryCache? discoveryCache,
        CancellationToken ct)
    {
        if (string.Equals(preferredBackend, SemanticBackendKind.SqlEngine, StringComparison.OrdinalIgnoreCase))
        {
            return [];
        }

        // If the anchor model's own backing table is already a MetricView, DatabricksMetricViewSemanticBackend handles it directly.
        if (resolvedTables.TryGetValue(joinPlan.AnchorModel.Name, out var anchorTable) &&
            anchorTable.Table.ObjectKind == DiscoveryObjectKind.MetricView)
        {
            return [];
        }

        var candidateTables = await DiscoverCandidateMetricViewTablesAsync(
            joinPlan.AnchorModel,
            fgRequestedMetrics,
            discoveryCache,
            ct).ConfigureAwait(false);
        if (candidateTables.Count == 0)
        {
            return [];
        }

        var modelMetrics = CollectCatalogMetricsForModel(joinPlan.AnchorModel, fgRequestedMetrics, allCatalogMetrics);
        var secCtx = SecurityPrincipalContext.FromPrincipal(principal);
        var results = new List<MetricViewCandidate>(candidateTables.Count);

        foreach (var mvTable in candidateTables)
        {
            if (!MetricViewConsistencyChecker.ValidateConsistency(
                    joinPlan.AnchorModel,
                    allModels,
                    modelMetrics,
                    mvTable,
                    out var diagnostics))
            {
                _logger?.LogWarning(
                    "Databricks metric view {MetricView} failed manifest consistency check for semantic model {Model} ({Codes}); pushdown disabled.",
                    mvTable.Identifier,
                    joinPlan.AnchorModel.Name,
                    string.Join(',', diagnostics.Select(d => d.Code).Distinct(StringComparer.Ordinal)));
                results.Add(new MetricViewCandidate(mvTable, Decision: null, IsConsistent: false, diagnostics));
                continue;
            }

            var mvDecision = await EvaluateMetricViewGovernanceAsync(
                principal,
                userSid,
                secCtx,
                mvTable,
                joinPlan,
                fgRequestedMetrics,
                resolvedTables,
                tableDecisions,
                ct).ConfigureAwait(false);

            results.Add(new MetricViewCandidate(mvTable, mvDecision, IsConsistent: true, []));
        }

        return results;
    }

    private async Task<IReadOnlyList<TableMetadata>> DiscoverCandidateMetricViewTablesAsync(
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtMetric> requestedMetrics,
        MetricViewDiscoveryCache? discoveryCache,
        CancellationToken ct)
    {
        var declaredTargets = MetricViewConsistencyChecker.ExtractDeclaredMetricViewNames(anchorModel, requestedMetrics);
        string? cacheKey = null;
        if (discoveryCache is not null)
        {
            cacheKey = $"{anchorModel.Name}\u001f{string.Join('\u001e', declaredTargets)}";
            if (discoveryCache.TryGetDiscovered(cacheKey, out var cached) && cached is not null)
            {
                return cached;
            }
        }

        var tables = new List<TableMetadata>();
        var seen = new HashSet<TableIdentifier>();

        foreach (var rawTarget in declaredTargets)
        {
            TableMetadata? resolved = null;
            bool hadCachedTarget = discoveryCache is not null && discoveryCache.TryGetDeclaredTarget(rawTarget, out resolved);
            if (!hadCachedTarget)
            {
                var candidateIds = MetricViewConsistencyChecker.CandidateIdentifiers(rawTarget);
                bool requireActiveMetricViewOnPointLookup = candidateIds.Count > 1;
                foreach (var candidateId in candidateIds)
                {
                    var found = await _metadataRepository.GetTableMetadataAsync(candidateId, ct).ConfigureAwait(false);
                    if (found is not null &&
                        (!requireActiveMetricViewOnPointLookup || (found.Table.IsActive && found.Table.ObjectKind == DiscoveryObjectKind.MetricView)))
                    {
                        resolved = found;
                        break;
                    }
                }

                if (resolved is null)
                {
                    var cleaned = rawTarget.Replace("\"", string.Empty, StringComparison.Ordinal)
                        .Replace("`", string.Empty, StringComparison.Ordinal)
                        .Trim();
                    var leaf = cleaned.Split('.').LastOrDefault()?.Trim();
                    if (!string.IsNullOrWhiteSpace(leaf) &&
                        leaf.Length <= CatalogTableQuery.MaxFilterLength &&
                        leaf.AsSpan().IndexOfAny('\0', '\r', '\n') < 0)
                    {
                        resolved = await CatalogTablePageReader.FindFirstAsync(
                            _metadataRepository,
                            new CatalogTableQuery(NamePrefix: leaf, Limit: CatalogTableQuery.MaxLimit),
                            t => t.Table.IsActive &&
                                 t.Table.ObjectKind == DiscoveryObjectKind.MetricView &&
                                 MetricViewConsistencyChecker.MatchesTableTarget(t.Identifier, rawTarget),
                            ct: ct).ConfigureAwait(false);
                    }
                }

                discoveryCache?.SetDeclaredTarget(rawTarget, resolved);
            }

            if (resolved is not null && seen.Add(resolved.Identifier))
            {
                tables.Add(resolved);
            }
        }

        // Also discover active metric views that declare semantic_model pointing to anchorModel (when no explicit manifest pointer matched).
        if (tables.Count == 0)
        {
            var activeMetricViews = discoveryCache is not null
                ? await discoveryCache.GetOrLoadActiveMetricViewsAsync(_metadataRepository, ct).ConfigureAwait(false)
                : await LoadAllActiveMetricViewsPagedAsync(_metadataRepository, ct).ConfigureAwait(false);

            foreach (var item in activeMetricViews)
            {
                if (item.Table.IsActive &&
                    item.Table.ObjectKind == DiscoveryObjectKind.MetricView &&
                    MetricViewConsistencyChecker.ReadViewTargetSemanticModels(item)
                        .Any(m => string.Equals(m, anchorModel.Name, StringComparison.OrdinalIgnoreCase)) &&
                    seen.Add(item.Identifier))
                {
                    tables.Add(item);
                }
            }
        }

        if (discoveryCache is not null && cacheKey is not null)
        {
            discoveryCache.SetDiscovered(cacheKey, tables);
        }

        return tables;
    }

    private static async Task<IReadOnlyList<TableMetadata>> LoadAllActiveMetricViewsPagedAsync(
        ITableMetadataRepository repository,
        CancellationToken ct)
    {
        var metricViews = new List<TableMetadata>();
        string? after = null;

        for (int pageIndex = 0; pageIndex < CatalogTablePageReader.DefaultMaxPages; pageIndex++)
        {
            var page = await repository.QueryTablesAsync(
                new CatalogTableQuery(After: after, Limit: CatalogTableQuery.MaxLimit),
                ct).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Catalog repository returned a null page.");

            foreach (var item in page.Items)
            {
                if (item.Table.IsActive && item.Table.ObjectKind == DiscoveryObjectKind.MetricView)
                {
                    metricViews.Add(item);
                }
            }

            if (!page.HasMore || string.IsNullOrEmpty(page.NextAfter))
            {
                return metricViews;
            }

            if (string.Equals(after, page.NextAfter, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("Catalog table keyset pagination failed to advance continuation cursor.");
            }

            after = page.NextAfter;
        }

        throw new InvalidOperationException($"Catalog table scan exceeded maximum page bound of {CatalogTablePageReader.DefaultMaxPages}.");
    }

    private async Task<TableAccessDecision> EvaluateMetricViewGovernanceAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        SecurityPrincipalContext secCtx,
        TableMetadata mvTable,
        SemanticJoinPlan joinPlan,
        IReadOnlyList<DbtMetric> fgRequestedMetrics,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> backingDecisions,
        CancellationToken ct)
    {
        var mvDecision = await _pdp.DecideReadAsync(
            mvTable,
            secCtx,
            AccessTransport.Analytics,
            requestedColumns: null,
            _logger,
            ct).ConfigureAwait(false);

        if (!mvDecision.IsAllowed && mvDecision.DenialKind == TableAccessDenialKind.ConsentMissing)
        {
            var supplemental = await BuildProjectedMetricViewConsentsAsync(
                principal,
                userSid,
                mvTable,
                joinPlan,
                fgRequestedMetrics,
                resolvedTables,
                backingDecisions,
                ct).ConfigureAwait(false);

            if (supplemental.Count > 0)
            {
                mvDecision = await _pdp.DecideReadAsync(
                    mvTable,
                    secCtx,
                    AccessTransport.Analytics,
                    requestedColumns: null,
                    _logger,
                    ct,
                    supplementalConsents: supplemental).ConfigureAwait(false);
            }
        }

        if (!mvDecision.IsAllowed)
        {
            return mvDecision;
        }

        return MergeBackingGovernanceOntoMetricView(mvTable, mvDecision, joinPlan, resolvedTables, backingDecisions);
    }

    private async Task<List<Consent>> BuildProjectedMetricViewConsentsAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TableMetadata mvTable,
        SemanticJoinPlan joinPlan,
        IReadOnlyList<DbtMetric> fgRequestedMetrics,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> backingDecisions,
        CancellationToken ct)
    {
        var projected = new List<Consent>();
        if (_consentRepository is null)
        {
            return projected;
        }

        var now = _timeProvider.GetUtcNow();
        var allSids = principal.GetAllUserSids();
        var groupSids = principal.GetGroupSids();
        var roles = principal.GetUserRoles();
        var subjects = (allSids.Count > 0 ? allSids : (IEnumerable<Sid>)[userSid])
            .Concat(groupSids)
            .Distinct()
            .ToList();

        var allSubjectConsents = (await _consentRepository.GetAllActiveConsentsForSubjectsAsync(subjects, roles, now, ct).ConfigureAwait(false))
            .Where(c => c.IsActive(now, _grantLimits) && c.Effect == ConsentEffect.Allow)
            .ToList();

        // Collect all metric-scoped, semantic-object, and backing-table Allow consents that already authorized the backing models.
        var sourceConsents = new List<Consent>();
        foreach (var c in allSubjectConsents)
        {
            if (fgRequestedMetrics.Any(m => MatchesMetricIdentifier(c.TableIdentifier, m.Name)) ||
                joinPlan.InvolvedModels.Any(m => MatchesSemanticObjectIdentifier(c.TableIdentifier, m.Name)) ||
                backingDecisions.Values.Any(d => d.Table == c.TableIdentifier))
            {
                sourceConsents.Add(c);
            }
        }

        // Also probe candidate metric/semantic-object/table identifiers via GetActiveConsentsForSubjectsAsync in case GetAllActiveConsentsForSubjectsAsync is stubbed.
        var candidateIds = new List<TableIdentifier>();
        foreach (var d in backingDecisions.Values)
        {
            candidateIds.Add(d.Table);
        }

        foreach (var m in fgRequestedMetrics)
        {
            candidateIds.AddRange(CandidateMetricIdentifiers(mvTable.Identifier, m.Name));
        }

        foreach (var mdl in joinPlan.InvolvedModels)
        {
            candidateIds.AddRange(CandidateSemanticObjectIdentifiers(mdl.Name));
        }

        foreach (var cid in candidateIds.Distinct())
        {
            var specific = await _consentRepository.GetActiveConsentsForSubjectsAsync(subjects, cid, now, ct).ConfigureAwait(false);
            foreach (var c in specific.Where(c => c.IsActive(now, _grantLimits) && c.Effect == ConsentEffect.Allow))
            {
                if (sourceConsents.All(existing => existing.Id != c.Id))
                {
                    sourceConsents.Add(c);
                }
            }
        }

        if (sourceConsents.Count == 0)
        {
            return projected;
        }

        // Map clear backing/metric/measure columns onto the metric view's measure/dimension/count columns, never elevating masked/denied columns.
        var mvClearColumns = ComputeProjectedClearColumnsForMetricView(mvTable, joinPlan, fgRequestedMetrics, resolvedTables, backingDecisions);
        var clearColumnRules = mvClearColumns
            .Select(colName => new ConsentColumnRule { ColumnName = colName, AccessLevel = ColumnAccessLevel.Clear })
            .ToList();

        projected.AddRange(ProjectSourceGrantsOntoMetricView(sourceConsents, mvTable, clearColumnRules));

        return projected;
    }

    /// <summary>
    /// Projects the allow grants of the source tables onto the metric view. Grants stay alternatives: each filtered grant becomes one grant of
    /// its own, and when any source grant has no row filter the view grant has none either (all rows), as in the SQL engine.
    /// </summary>
    internal static List<Consent> ProjectSourceGrantsOntoMetricView(
        IReadOnlyList<Consent> sourceConsents,
        TableMetadata mvTable,
        IReadOnlyList<ConsentColumnRule> clearColumnRules)
    {
        var filtered = sourceConsents.Where(static c => c.RowFilters is { Count: > 0 }).ToList();
        if (filtered.Count < sourceConsents.Count)
        {
            // A source grant without row filters allows every row, so the view grant has none either.
            filtered = [];
        }

        var grants = filtered.Count > 0 ? filtered : [sourceConsents[0]];
        var projectedGrants = new List<Consent>(grants.Count);
        foreach (var source in grants)
        {
            projectedGrants.Add(new Consent
            {
                Id = source.Id,
                TableId = mvTable.Table.Id,
                TableIdentifier = mvTable.Identifier,
                ConsentRequestId = source.ConsentRequestId,
                Effect = ConsentEffect.Allow,
                GranteeType = source.GranteeType,
                GranteeSid = source.GranteeSid,
                ValidFrom = source.ValidFrom,
                ValidTo = source.ValidTo,
                IsRevoked = false,
                ColumnRules = clearColumnRules.ToList(),
                RowFilters = filtered.Count > 0 ? source.RowFilters : []
            });
        }

        return projectedGrants;
    }

    private static List<string> ComputeProjectedClearColumnsForMetricView(
        TableMetadata mvTable,
        SemanticJoinPlan joinPlan,
        IReadOnlyList<DbtMetric> fgRequestedMetrics,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> backingDecisions)
    {
        var clearCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Allow view measure columns when the underlying backing column/model allows clear access.
        foreach (var (measureName, rm) in joinPlan.RequiredMeasures)
        {
            var sourceMetric = fgRequestedMetrics.FirstOrDefault(m =>
                string.Equals(m.Name, measureName, StringComparison.OrdinalIgnoreCase) ||
                m.Measures.Contains(measureName, StringComparer.OrdinalIgnoreCase));
            var mvCol = MetricViewConsistencyChecker.FindMeasureColumn(mvTable, sourceMetric, rm.Measure.Name, rm.Measure.Expr);
            if (mvCol is null || mvCol.DiscoveryHidden)
            {
                continue;
            }

            bool backingClear = true;
            if (backingDecisions.TryGetValue(rm.Model.Name, out var bDec))
            {
                var backingCol = !string.IsNullOrWhiteSpace(rm.Measure.Expr) ? rm.Measure.Expr.Trim() : rm.Measure.Name;
                var backingTbl = resolvedTables.GetValueOrDefault(rm.Model.Name);
                backingClear = bDec.GetEffectiveColumnAccess(backingCol, backingTbl) == ColumnAccessLevel.Clear;
            }

            if (backingClear && !ClassificationMetadata.IsColumnSensitive(mvTable, mvCol.ColumnName))
            {
                clearCols.Add(mvCol.ColumnName);
            }
        }

        // Allow the declared count measure for k-anonymity enforcement (unless masked/sensitive on the view).
        if (!string.IsNullOrWhiteSpace(mvTable.Table.MetricViewCountMeasure))
        {
            var countCol = mvTable.Columns.FirstOrDefault(c =>
                string.Equals(c.ColumnName, mvTable.Table.MetricViewCountMeasure, StringComparison.OrdinalIgnoreCase) &&
                !c.DiscoveryHidden &&
                c.Role == MetricViewColumnRole.Measure);
            if (countCol is not null && !ClassificationMetadata.IsColumnSensitive(mvTable, countCol.ColumnName))
            {
                clearCols.Add(countCol.ColumnName);
            }
        }

        // Allow dimension columns that are Clear on their owning backing model and not sensitive/masked on the view itself.
        foreach (var col in mvTable.Columns)
        {
            if (col.DiscoveryHidden || col.Role != MetricViewColumnRole.Dimension)
            {
                continue;
            }

            if (ClassificationMetadata.IsColumnSensitive(mvTable, col.ColumnName))
            {
                continue;
            }

            var dimAlias = MetricViewConsistencyChecker.ReadColumnMetaValue(col, "autheris.dimension", "dimension") ?? col.ColumnName;
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dimAlias);
            var ownerName = joinPlan.DimensionToModel.GetValueOrDefault(dimAlias)
                ?? joinPlan.DimensionToModel.GetValueOrDefault(leaf)
                ?? joinPlan.AnchorModel.Name;
            var ownerModel = joinPlan.InvolvedModels.FirstOrDefault(m => string.Equals(m.Name, ownerName, StringComparison.OrdinalIgnoreCase))
                ?? joinPlan.AnchorModel;
            var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);

            if (backingDecisions.TryGetValue(ownerModel.Name, out var dec))
            {
                var ownerTbl = resolvedTables.GetValueOrDefault(ownerModel.Name);
                if (dec.GetEffectiveColumnAccess(physCol, ownerTbl) == ColumnAccessLevel.Clear &&
                    dec.GetEffectiveColumnAccess(leaf, ownerTbl) == ColumnAccessLevel.Clear)
                {
                    clearCols.Add(col.ColumnName);
                }
            }
            else
            {
                clearCols.Add(col.ColumnName);
            }
        }

        return clearCols.ToList();
    }

    private static TableAccessDecision MergeBackingGovernanceOntoMetricView(
        TableMetadata mvTable,
        TableAccessDecision mvDecision,
        SemanticJoinPlan joinPlan,
        IReadOnlyDictionary<string, TableMetadata> resolvedTables,
        IReadOnlyDictionary<string, TableAccessDecision> backingDecisions)
    {
        var merged = mvDecision;

        // 1. Tighten column access using backing table decisions (Mask/Deny on backing table overrides Clear on view).
        var mergedColumnAccess = new Dictionary<string, ColumnAccessLevel>(merged.ColumnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var col in mvTable.Columns)
        {
            if (col.Role != MetricViewColumnRole.Dimension || col.DiscoveryHidden)
            {
                continue;
            }

            var dimAlias = MetricViewConsistencyChecker.ReadColumnMetaValue(col, "autheris.dimension", "dimension") ?? col.ColumnName;
            var leaf = SemanticEntityJoinPlanner.StripEntityPrefix(dimAlias);
            var ownerName = joinPlan.DimensionToModel.GetValueOrDefault(dimAlias)
                ?? joinPlan.DimensionToModel.GetValueOrDefault(leaf);
            DbtSemanticModel? ownerModel = ownerName is not null
                ? joinPlan.InvolvedModels.FirstOrDefault(m => string.Equals(m.Name, ownerName, StringComparison.OrdinalIgnoreCase))
                : joinPlan.InvolvedModels.FirstOrDefault(m =>
                    m.Dimensions.Any(d => string.Equals(d.Name, leaf, StringComparison.OrdinalIgnoreCase) || string.Equals(d.ColumnExpr, col.ColumnName, StringComparison.OrdinalIgnoreCase)) ||
                    m.Entities.Any(e => string.Equals(e.Name, leaf, StringComparison.OrdinalIgnoreCase) || string.Equals(e.ColumnExpr, col.ColumnName, StringComparison.OrdinalIgnoreCase)));

            if (ownerModel is null || !backingDecisions.TryGetValue(ownerModel.Name, out var bDec))
            {
                continue;
            }

            var ownerTbl = resolvedTables.GetValueOrDefault(ownerModel.Name);
            var physCol = SqlEngineSemanticBackend.ResolveDimensionColumnExpr(ownerModel, leaf);
            var physAccess = bDec.GetEffectiveColumnAccess(physCol, ownerTbl);
            var leafAccess = bDec.GetEffectiveColumnAccess(leaf, ownerTbl);
            var strictestBacking = StricterAccess(physAccess, leafAccess);
            if (strictestBacking != ColumnAccessLevel.Clear)
            {
                var current = mergedColumnAccess.TryGetValue(col.ColumnName, out var existing) ? existing : ColumnAccessLevel.Clear;
                mergedColumnAccess[col.ColumnName] = StricterAccess(current, strictestBacking);
            }
        }

        if (mergedColumnAccess.Count != merged.ColumnAccess.Count ||
            mergedColumnAccess.Any(kv => !merged.ColumnAccess.TryGetValue(kv.Key, out var ex) || ex != kv.Value))
        {
            merged = merged with { ColumnAccess = mergedColumnAccess };
        }

        // 2. Compose all backing table RLS row filters onto the metric view decision (re-targeting dialect cleanly and avoiding duplicates).
        var mvDialect = SqlDialectMapper.TryToTargetDialect(mvTable.Dialect, out var mappedDialect)
            ? mappedDialect
            : TargetSqlDialect.Databricks;
        var renderer = new PolicyPredicateRenderer();

        foreach (var model in joinPlan.InvolvedModels)
        {
            if (!backingDecisions.TryGetValue(model.Name, out var bDec) || !bDec.HasRowFilter)
            {
                continue;
            }

            if (bDec.RowPolicy is PolicyPredicateRowPolicy backingTyped)
            {
                if (merged.RowPolicy is PolicyPredicateRowPolicy existingTyped &&
                    string.Equals(existingTyped.Fingerprint, backingTyped.Fingerprint, StringComparison.Ordinal))
                {
                    continue;
                }

                var retargeted = backingTyped.Dialect == mvDialect
                    ? backingTyped
                    : new PolicyPredicateRowPolicy(backingTyped.Predicate, mvDialect, renderer);
                merged = merged.WithAdditionalRowPolicy(retargeted);
                continue;
            }

            if (!string.IsNullOrWhiteSpace(bDec.CombinedRowFilterSql) &&
                !string.IsNullOrWhiteSpace(merged.CombinedRowFilterSql) &&
                string.Equals(merged.CombinedRowFilterSql, bDec.CombinedRowFilterSql, StringComparison.Ordinal))
            {
                continue;
            }

            if (bDec.RowPolicy is not null)
            {
                merged = merged.WithAdditionalRowPolicy(bDec.RowPolicy);
            }
            else if (!string.IsNullOrWhiteSpace(bDec.CombinedRowFilterSql))
            {
                merged = merged.WithAdditionalRowFilter(bDec.CombinedRowFilterSql);
            }
        }

        return merged;
    }

    private static ColumnAccessLevel StricterAccess(ColumnAccessLevel a, ColumnAccessLevel b) =>
        (ColumnAccessLevel)Math.Max((int)a, (int)b);

    private static List<DbtMetric> CollectCatalogMetricsForModel(
        DbtSemanticModel anchorModel,
        IReadOnlyList<DbtMetric> fgRequestedMetrics,
        IReadOnlyList<DbtMetric> allCatalogMetrics)
    {
        var result = new List<DbtMetric>(fgRequestedMetrics.Count);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var m in fgRequestedMetrics)
        {
            if (seen.Add(m.Name))
            {
                result.Add(m);
            }
        }

        foreach (var m in allCatalogMetrics)
        {
            bool belongsToModel =
                string.Equals(m.AggregationParams?.SemanticModel, anchorModel.Name, StringComparison.OrdinalIgnoreCase) ||
                m.Measures.Any(ms => anchorModel.Measures.Any(mm => string.Equals(mm.Name, ms, StringComparison.OrdinalIgnoreCase))) ||
                (m.Meta.TryGetValue("model", out var mm1) && string.Equals(mm1, anchorModel.Name, StringComparison.OrdinalIgnoreCase)) ||
                (m.Meta.TryGetValue("semantic_model", out var sm1) && string.Equals(sm1, anchorModel.Name, StringComparison.OrdinalIgnoreCase));
            if (belongsToModel && seen.Add(m.Name))
            {
                result.Add(m);
            }
        }

        return result;
    }
}
