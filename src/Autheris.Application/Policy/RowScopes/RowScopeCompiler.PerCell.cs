namespace Autheris.Application.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity.Attributes;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

public sealed partial class RowScopeCompiler
{
    /// <summary>
    /// Groups contributing allow consents by effective column signature, compiles each signature's unioned row scope,
    /// and projects either a flat single-signature decision or a per-cell column policy.
    /// </summary>
    internal async ValueTask<PerCellCompileResult> CompilePerCellConsentsAsync(
        TableAccessDecision baseDecision,
        TableAccessQuery query,
        IReadOnlyList<Consent> activeConsents,
        IReadOnlyList<Consent> contributingAllows,
        ICallerAttributeResolver? callerAttributes,
        CancellationToken ct)
    {
        if (PerCellCompileOverrideForTesting?.Invoke(baseDecision, query, activeConsents, contributingAllows) is { } overrideResult)
        {
            return overrideResult;
        }

        var table = query.Metadata.Identifier;
        var metadata = query.Metadata;
        var dialect = PolicyParameterNamer.ToTargetDialect(metadata.Dialect);
        var now = _timeProvider.GetUtcNow();

        var callerScopes = ResolveCallerScopes(query);
        // One rule for every path: the column rules of each applicable DENY apply to all rows, its row filters apply in addition.
        var restrictions = ExplicitDenyCollector.Collect(
            ExplicitDenyCollector.ApplicableDenies(activeConsents, table, now, query.UserSid, query.GroupSids, query.Roles, query.AllUserSids, _grantLimits),
            callerScopes);
        (var snapshot, var uncovered, baseDecision, contributingAllows) = await SelectCoveringAsync(baseDecision, contributingAllows, query, ct).ConfigureAwait(false);
        if (uncovered is not null) return DeniedPerCell(table, uncovered, restrictions);
        IReadOnlyDictionary<Guid, IReadOnlyDictionary<string, Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome>>? perGrantOutcomes = null;
        IReadOnlyDictionary<string, Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome>? combinedClassWinners = null;
        if (_classificationResolver is not null &&
            (metadata.ColumnClassifications.Count > 0 ||
             _classificationResolver.HasRepository))
        {
            (perGrantOutcomes, combinedClassWinners) = await _classificationResolver.ResolveForTableAsync(
                metadata, contributingAllows, callerScopes, columnRowPrefetch: query.ColumnRowPrefetch, unmask: query.Unmask, ct: ct, effective: query.ColumnPolicy).ConfigureAwait(false);
        }

        var hardDenied = restrictions.DeniedColumns;
        var hardMasked = restrictions.MaskedColumns;
        var denyRowFilters = restrictions.DenyRowFilters;
        var unmasked = await ColumnReleaseRule.CoverageForRulesAsync(contributingAllows, query, ct).ConfigureAwait(false);
        var columnUniverse = CollectColumnUniverse(metadata, contributingAllows);
        var groups = new Dictionary<string, SignatureGroup>(StringComparer.Ordinal);
        var orderedKeys = new List<string>();

        foreach (var allow in contributingAllows)
        {
            IReadOnlyDictionary<string, Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome>? grantClassOutcomes = null;
            perGrantOutcomes?.TryGetValue(allow.Id, out grantClassOutcomes);
            var (colMap, implicitMasked) = ComputeGrantEffectiveColumns(
                allow, metadata, columnUniverse, callerScopes, hardDenied, hardMasked, baseDecision.ScopeClearance, query, unmasked, grantClassOutcomes);

            string sigKey = PerCellColumnPolicy.BuildSignatureKey(colMap);
            if (!groups.TryGetValue(sigKey, out var group))
            {
                group = new SignatureGroup(sigKey, colMap, new HashSet<string>(implicitMasked, StringComparer.OrdinalIgnoreCase), []);
                groups[sigKey] = group;
                orderedKeys.Add(sigKey);
            }
            else
            {
                group.ImplicitMasked.IntersectWith(implicitMasked);
            }

            group.Grants.Add(RowScopeCompileRequest.FromConsent(allow));
        }

        // Single signature: compile flat union without CASE WHEN or RowDependent state.
        if (orderedKeys.Count <= 1)
        {
            var singleOutcome = await CompileGrantsOnlyAsync(new RowScopeCompileRequest(
                query.UserSid,
                query.GroupSids,
                metadata,
                contributingAllows.Select(RowScopeCompileRequest.FromConsent).ToList(),
                DenyRowFilters: denyRowFilters,
                ObjectKind: query.ObjectKind,
                AllUserSids: query.AllUserSids,
                Snapshot: snapshot,
                IncludeHardPolicies: false), ct).ConfigureAwait(false);

            if (singleOutcome.IsDenied)
            {
                return DeniedPerCell(table, singleOutcome, restrictions);
            }

            var cleared = ColumnReleaseRule.KeepRecorded(baseDecision with
            {
                CombinedRowFilterSql = null,
                RowFilterParameters = null,
                ConsentFilterRecipe = null,
                ColumnAccess = groups[orderedKeys[0]].ColumnAccess,
                ColumnMasks = BuildClassificationMaskPolicy(combinedClassWinners) ?? baseDecision.ColumnMasks
            }, groups[orderedKeys[0]].ImplicitMasked, contributingAllows);
            if (singleOutcome.Predicate == null)
            {
                return new PerCellCompileResult(cleared, []);
            }

            var (boundPred, singleAudit) = await ResolveAttributesAsync(singleOutcome.Predicate, singleOutcome.CallerAttributes, query, callerAttributes, ct).ConfigureAwait(false);
            var singlePolicy = _rowPolicyFactory.FromPredicate(boundPred, dialect);
            return new PerCellCompileResult(cleared.WithAdditionalRowPolicy(singlePolicy), singleAudit);
        }

        var renderer = new PolicyPredicateRenderer();
        int paramSeq = 0;
        Func<int> nextSeq = () => paramSeq++;

        var sigSpecs = new List<PerCellSignatureSpec>(orderedKeys.Count);
        var sigScopes = new List<GrantSignatureScope>(orderedKeys.Count);
        var implicitPerSig = new List<IReadOnlySet<string>>(orderedKeys.Count);
        var allAudits = new List<CallerAttributeAuditEntry>();
        var auditKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string key in orderedKeys)
        {
            var group = groups[key];
            var groupReq = new RowScopeCompileRequest(
                query.UserSid,
                query.GroupSids,
                metadata,
                group.Grants,
                ObjectKind: query.ObjectKind,
                AllUserSids: query.AllUserSids,
                IncludeHardPolicies: false);

            var (denial, groupPred, unfilteredUnion) = await CompileGrantUnionAsync(
                groupReq, snapshot, dialect, nextSeq, ct).ConfigureAwait(false);
            if (denial is not null)
            {
                return DeniedPerCell(table, denial, restrictions);
            }

            bool isUnfiltered = unfilteredUnion || groupPred is null;
            PolicyPredicate sigPred;
            if (isUnfiltered)
            {
                sigPred = PerCellColumnPolicy.TautologyPredicate();
            }
            else
            {
                var callerAttrs = CallerAttributeBinder.SlotAttributes(groupPred!)
                    .Distinct(StringComparer.Ordinal)
                    .Order(StringComparer.Ordinal)
                    .ToList();
                var (bound, audits) = await ResolveAttributesAsync(groupPred!, callerAttrs, query, callerAttributes, ct).ConfigureAwait(false);
                sigPred = bound;
                foreach (var a in audits)
                {
                    if (auditKeys.Add($"{a.Id}:{a.Outcome}"))
                    {
                        allAudits.Add(a);
                    }
                }
            }

            sigSpecs.Add(new PerCellSignatureSpec(sigPred, isUnfiltered));
            var scopePolicy = new PolicyPredicateRowPolicy(sigPred, dialect, renderer);
            sigScopes.Add(new GrantSignatureScope(key, group.ColumnAccess, scopePolicy));
            implicitPerSig.Add(group.ImplicitMasked);
        }

        PolicyPredicate? denyPredicate = denyRowFilters.Count > 0
            ? BuildDenyRowFiltersPredicate(denyRowFilters, metadata, dialect)
            : null;

        var perCellPolicy = PerCellColumnPolicy.RebuildCore(
            sigSpecs,
            sigScopes,
            implicitPerSig,
            denyPredicate,
            dialect,
            out var combinedColumnAccess,
            out var rowDependentColumns);

        var clearedBase = baseDecision with
        {
            CombinedRowFilterSql = null,
            RowFilterParameters = null,
            ConsentFilterRecipe = null, UnreleasedClearColumns = null,
            ColumnAccess = combinedColumnAccess,
            RowDependentColumns = rowDependentColumns.Count > 0 ? rowDependentColumns : null,
            ColumnSignatures = perCellPolicy is not null ? sigScopes : null,
            PerCellColumns = perCellPolicy,
            ColumnMasks = BuildClassificationMaskPolicy(combinedClassWinners) ?? baseDecision.ColumnMasks
        };

        PolicyPredicate? combinedRowPred = sigSpecs.Exists(static s => s.IsUnfiltered)
            ? denyPredicate
            : CombineOrAndNarrow(sigSpecs.Select(static s => s.Scope), denyPredicate);

        if (combinedRowPred is not null)
        {
            var overallRowPolicy = _rowPolicyFactory.FromPredicate(combinedRowPred, dialect);
            // Set RowPolicy directly via WithAdditionalRowPolicy without re-wrapping PerCellColumns' narrowing.
            var text = overallRowPolicy.Project();
            clearedBase = clearedBase with
            {
                RowPolicy = overallRowPolicy,
                CombinedRowFilterSql = text.Sql,
                RowFilterParameters = text.Parameters
            };
        }

        return new PerCellCompileResult(clearedBase, allAudits);
    }

    /// <summary>
    /// The allow grants whose row scope covers the table. A grant whose scope needs a column that the table does not have contributes nothing:
    /// neither rows nor columns, and it does not reduce what the other grants give. A scope that cannot be evaluated (unknown or inactive
    /// policy) denies, and so does a table that no grant covers.
    /// </summary>
    private async ValueTask<(VirtualFilterSnapshot? Snapshot, RowScopeCompileOutcome? Denial, TableAccessDecision Decision, IReadOnlyList<Consent> Allows)> SelectCoveringAsync(
        TableAccessDecision decision, IReadOnlyList<Consent> allows, TableAccessQuery query, CancellationToken ct)
    {
        var (snapshot, denial, covering) = await SplitCoveringAsync(allows, query, ct).ConfigureAwait(false);
        if (denial is not null || covering.Count == allows.Count)
        {
            return (snapshot, denial, decision, allows);
        }

        // the id of the grant, and the ids of its row filters: a reason names either
        var uncovered = allows.Except(covering).SelectMany(static c => c.RowFilters.Select(static f => f.Id).Append(c.Id))
            .Select(static id => id.ToString("D")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        decision = decision with
        {
            HasUnconstrainedColumnAllow = decision.HasUnconstrainedColumnAllow && covering.Any(static c => c.ColumnRules.Count == 0),
            Grants = [.. decision.Grants.Where(g => !uncovered.Contains(g.GrantId))],
            Reasons = [.. decision.Reasons.Where(r => r.SourceId is null || !uncovered.Contains(r.SourceId))]
        };
        return (snapshot, covering.Count == 0 ? NoContributingGrant(query.Metadata) : null, decision, covering);
    }

    /// <summary>
    /// The consents without the allow grants that do not cover the table (<see cref="SelectCoveringAsync"/>); every DENY stays. The column
    /// stages of reads and writes use it, so a grant that gives no rows gives no columns either. A scope that cannot be evaluated leaves
    /// the list unchanged: the row scope stage denies it. A caller that builds rows from the result must treat an emptied list as a denial.
    /// </summary>
    internal async ValueTask<IReadOnlyList<Consent>> WithoutUncoveredAsync(IReadOnlyList<Consent> consents, TableAccessQuery query, CancellationToken ct)
    {
        List<Consent> allows = [.. consents.Where(static c => c.Effect == ConsentEffect.Allow)];
        var (_, denial, covering) = await SplitCoveringAsync(allows, query, ct).ConfigureAwait(false);
        if (denial is not null || covering.Count == allows.Count)
        {
            return consents;
        }

        return [.. consents.Where(c => c.Effect != ConsentEffect.Allow || covering.Contains(c))];
    }

    private async ValueTask<(VirtualFilterSnapshot? Snapshot, RowScopeCompileOutcome? Denial, IReadOnlyList<Consent> Covering)> SplitCoveringAsync(
        IReadOnlyList<Consent> allows, TableAccessQuery query, CancellationToken ct)
    {
        if (allows.All(static c => c.RowScope.Count == 0))
        {
            return (null, null, allows);
        }

        var (snapshot, unavailable) = await LoadSnapshotAsync(ct).ConfigureAwait(false);
        if (unavailable is not null)
        {
            return (null, unavailable, allows);
        }

        var request = new RowScopeCompileRequest(query.UserSid, query.GroupSids, query.Metadata, [], ObjectKind: query.ObjectKind);
        var filters = FiltersByName(snapshot);
        var covering = new List<Consent>(allows.Count);
        foreach (var allow in allows)
        {
            var (denial, entries) = ResolveGrantEntries(RowScopeCompileRequest.FromConsent(allow), filters, request);
            if (denial is not null)
            {
                return (snapshot, denial, allows);
            }

            if (entries is not null)
            {
                covering.Add(allow);
            }
        }

        return (snapshot, null, covering);
    }

    private static PerCellCompileResult DeniedPerCell(TableIdentifier table, RowScopeCompileOutcome outcome, ExplicitRestrictions restrictions) =>
        new(TableAccessDecision.Denied(table, outcome.DenyReason ?? "Denied by row scope.") with
        {
            DenialKind = TableAccessDenialKind.Policy,
            ExplicitRestrictions = restrictions,
            Reasons = [new DecisionReason(outcome.DenyStep ?? DecisionStep.DefaultDeny, outcome.DenyCode ?? "ROW_SCOPE_DENIED", "RowScope", null)]
        }, []);

    internal static PerCellCompileResult DeniedPerCellForTesting(TableIdentifier table, string reason) =>
        DeniedPerCell(table, RowScopeCompileOutcome.Deny("ROW_SCOPE_DENIED", reason), ExplicitRestrictions.None);

    private static async Task<(PolicyPredicate Predicate, IReadOnlyList<CallerAttributeAuditEntry> Audit)> ResolveAttributesAsync(
        PolicyPredicate predicate,
        IReadOnlyList<string> requiredAttributes,
        TableAccessQuery query,
        ICallerAttributeResolver? callerAttributes,
        CancellationToken ct)
    {
        if (requiredAttributes.Count == 0)
        {
            return (predicate, []);
        }

        var (bound, audit) = await TableAccessPolicy.BindVirtualFilterAttributesCoreAsync(predicate, requiredAttributes, query, callerAttributes, ct).ConfigureAwait(false);
        return (bound, audit ?? []);
    }

    private static PolicyPredicate? CombineOrAndNarrow(IEnumerable<PolicyPredicate> branches, PolicyPredicate? narrowing)
    {
        PolicyPredicate? union = null;
        foreach (var branch in branches)
        {
            union = union is null ? branch : union.Or(branch);
        }

        if (union is null)
        {
            return narrowing;
        }

        return narrowing is null ? union : union.And(narrowing);
    }

    private static HashSet<string> ResolveCallerScopes(TableAccessQuery query)
    {
        var scopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var claims = query.Claims ?? query.Principal?.Claims;
        if (claims is null)
        {
            return scopes;
        }

        foreach (var claim in claims)
        {
            if (Autheris.Domain.Security.TokenAccessScope.IsJwtScopeClaimType(claim.Type))
            {
                foreach (var token in claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    scopes.Add(token);
                }
            }
        }

        return scopes;
    }

    private static List<string> CollectColumnUniverse(TableMetadata metadata, IReadOnlyList<Consent> allows)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var col in metadata.Columns)
        {
            if (seen.Add(col.ColumnName))
            {
                result.Add(col.ColumnName);
            }
        }

        foreach (var allow in allows)
        {
            foreach (var rule in allow.ColumnRules)
            {
                if (seen.Add(rule.ColumnName))
                {
                    result.Add(rule.ColumnName);
                }
            }
        }

        return result;
    }

    private static (Dictionary<string, ColumnAccessLevel> Map, HashSet<string> ImplicitMasked) ComputeGrantEffectiveColumns(
        Consent allow,
        TableMetadata metadata,
        IReadOnlyList<string> columnUniverse,
        IReadOnlySet<string> callerScopes,
        IReadOnlySet<string> hardDenied,
        IReadOnlySet<string> hardMasked,
        RestrictedScopeClearance? clearance,
        TableAccessQuery query,
        Autheris.Application.Policy.Protection.UnmaskCoverage unmasked,
        IReadOnlyDictionary<string, Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome>? classOutcomes = null)
    {
        var map = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        var implicitMasked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string colName in columnUniverse)
        {
            if (hardDenied.Contains(colName))
            {
                map[colName] = ColumnAccessLevel.Deny;
                continue;
            }

            var metaCol = metadata.GetColumn(colName);
            if (allow.IsPatternGrant && metaCol?.DiscoveryHidden == true)
            {
                map[colName] = ColumnAccessLevel.Deny;
                continue;
            }

            var raw = ConsentResolutionService.ResolveConsentColumnLevel(
                allow, colName, callerScopes, requireExplicitRule: ConsentResolutionService.RequiresExplicitColumnRule(metadata, metaCol));
            if (hardMasked.Contains(colName) && raw == ColumnAccessLevel.Clear)
            {
                raw = ColumnAccessLevel.Mask;
            }

            if (raw == ColumnAccessLevel.Deny)
            {
                map[colName] = ColumnAccessLevel.Deny;
                continue;
            }

            Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome? classOutcome = null;
            if (classOutcomes is not null && classOutcomes.TryGetValue(colName, out classOutcome))
            {
                if (classOutcome.AccessLevel == ColumnAccessLevel.Deny)
                {
                    map[colName] = ColumnAccessLevel.Deny;
                    continue;
                }

                if (classOutcome.AccessLevel == ColumnAccessLevel.Mask && raw == ColumnAccessLevel.Clear)
                {
                    raw = ColumnAccessLevel.Mask;
                }
            }

            bool classified = ClassificationMetadata.IsColumnSensitive(metadata, metaCol, colName);
            bool hasExplicitClear = raw == ColumnAccessLevel.Clear &&
                (classOutcome?.AccessLevel == ColumnAccessLevel.Clear || ColumnReleaseRule.ReleasesOrUnmasked(allow, colName, callerScopes, query, unmasked));

            bool clearancePermits = clearance is null || clearance.Permits(colName);
            if (classified && (!hasExplicitClear || !clearancePermits))
            {
                if (raw == ColumnAccessLevel.Clear && !hasExplicitClear && clearancePermits)
                {
                    implicitMasked.Add(colName);
                }

                map[colName] = ColumnAccessLevel.Mask;
            }
            else
            {
                map[colName] = raw;
            }
        }

        return (map, implicitMasked);
    }

    private static ColumnMaskPolicy? BuildClassificationMaskPolicy(
        IReadOnlyDictionary<string, Autheris.Application.Policy.Classification.ColumnClassificationGrantOutcome>? winners)
    {
        if (winners is null || winners.Count == 0)
        {
            return null;
        }

        Dictionary<string, MaskSpec>? specs = null;
        foreach (var (colName, outcome) in winners)
        {
            if (outcome.MaskSpec is null)
            {
                continue;
            }

            specs ??= new Dictionary<string, MaskSpec>(StringComparer.OrdinalIgnoreCase);
            specs[colName] = outcome.MaskSpec;
        }

        return specs is { Count: > 0 } ? new ColumnMaskPolicy(specs) : null;
    }

    private sealed record SignatureGroup(
        string Key,
        Dictionary<string, ColumnAccessLevel> ColumnAccess,
        HashSet<string> ImplicitMasked,
        List<RowScopeGrant> Grants);
}
