using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

namespace Autheris.Application.Services;

public sealed class ConsentResolutionService : IConsentResolutionService
{
    /// <summary>The reason code of a decision denied because a stored row filter cannot be rendered.</summary>
    public const string RowFilterNotEvaluableCode = "POLICY_UNAVAILABLE";

    private readonly IIndividualGrantLimits _grantLimits;
    private readonly IRowFilterSqlBuilder _sqlBuilder;
    private readonly IRestrictedScopePolicy _restrictedScopes;
    private readonly ILogger<ConsentResolutionService>? _logger;
    private readonly TimeProvider _timeProvider;

    /// <param name="sqlBuilder">Row filter SQL builder; defaults to <see cref="RowFilterSqlBuilder"/>.</param>
    /// <param name="restrictedScopes">The restricted scopes;<c>null</c> = the secure default (<c>Agent.Read</c>), also for parameterless construction.</param>
    /// <param name="logger">Receives the exception type only when the restriction step fails.</param>
    /// <param name="timeProvider">Clock used for grant validity checks; defaults to <see cref="TimeProvider.System"/>.</param>
    public ConsentResolutionService(
        IRowFilterSqlBuilder? sqlBuilder = null,
        IRestrictedScopePolicy? restrictedScopes = null,
        ILogger<ConsentResolutionService>? logger = null,
        TimeProvider? timeProvider = null,
        IIndividualGrantLimits? individualGrantLimits = null)
    {
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
        _sqlBuilder = sqlBuilder ?? new RowFilterSqlBuilder();
        _restrictedScopes = restrictedScopes ?? RestrictedScopePolicy.Default;
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public TableAccessDecision ResolveAccess(
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<string> userRoles,
        TableIdentifier table,
        IReadOnlyList<Consent> activeConsents,
        DatabaseDialect dialect,
        IReadOnlySet<Sid>? allUserSids = null,
        IReadOnlySet<string>? callerScopes = null) =>
        ResolveAccess(userSid, subjectGroupSids, userRoles, table, activeConsents, dialect, allUserSids, callerScopes, tableMetadata: null, nowUtc: null);

    public TableAccessDecision ResolveAccess(
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<string> userRoles,
        TableIdentifier table,
        IReadOnlyList<Consent> activeConsents,
        DatabaseDialect dialect,
        IReadOnlySet<Sid>? allUserSids,
        IReadOnlySet<string>? callerScopes,
        TableMetadata? tableMetadata) =>
        ResolveAccess(userSid, subjectGroupSids, userRoles, table, activeConsents, dialect, allUserSids, callerScopes, tableMetadata, nowUtc: null);

    public TableAccessDecision ResolveAccess(
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<string> userRoles,
        TableIdentifier table,
        IReadOnlyList<Consent> activeConsents,
        DatabaseDialect dialect,
        IReadOnlySet<Sid>? allUserSids,
        IReadOnlySet<string>? callerScopes,
        TableMetadata? tableMetadata,
        DateTimeOffset? nowUtc)
    {
        var now = nowUtc ?? _timeProvider.GetUtcNow();

        // 1. Identify applicable active consents for Subject Set S (hidden objects never get Allow from pattern grants)
        bool isHiddenTable = tableMetadata?.Table.DiscoveryHidden == true;
        var applicable = activeConsents
            .Where(c => IsApplicable(c, table, now, userSid, subjectGroupSids, userRoles, allUserSids, _grantLimits)
                        && !(isHiddenTable && c.IsPatternGrant && c.Effect == ConsentEffect.Allow))
            .ToList();

        // Separate into A (ALLOW) and D (DENY). Write-only consents (WriteRules without ColumnRules) never grant read access.
        var aConsents = applicable.Where(c => c.Effect == ConsentEffect.Allow && (c.WriteRules.Count == 0 || c.ColumnRules.Count > 0)).ToList();
        var dConsents = applicable.Where(c => c.Effect == ConsentEffect.Deny).ToList();

        // Rule 1: Hard Table DENY
        // A deny consent with no column rules is considered a table-level DENY
        var tableDenies = dConsents
            .Where(c => c.ColumnRules.Count == 0 && c.RowFilters.Count == 0)
            .OrderBy(c => c.Id)
            .ToList();
        if (tableDenies.Count > 0)
        {
            var denyReasons = tableDenies
                .Select(c => new DecisionReason(DecisionStep.ExplicitDeny, "GRANT_DENY", MapGrantSourceKind(c).ToString(), c.Id.ToString("D")))
                .ToList();
            return TableAccessDecision.Denied(table, "Hard DENY: Active table-level DENY applies to subject.") with
            {
                DenialKind = TableAccessDenialKind.ConsentDeny,
                Reasons = denyReasons,
                ExplicitRestrictions = BuildExplicitRestrictions(dConsents, callerScopes, denyNotEvaluable: false)
            };
        }

        // Rule 2: Zero Trust - If A is empty, deny access (while still evaluating explicit DENY column/row rules for baseline callers)
        if (aConsents.Count == 0)
        {
            var (denyHardCols, denyMaskedCols) = CollectDenyColumnRules(dConsents, callerScopes);
            var denyColAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
            foreach (var col in denyHardCols)
            {
                denyColAccess[col] = ColumnAccessLevel.Deny;
            }

            foreach (var col in denyMaskedCols)
            {
                if (!denyHardCols.Contains(col))
                {
                    denyColAccess[col] = ColumnAccessLevel.Mask;
                }
            }

            var orderedDenies = dConsents.OrderBy(c => c.Id).ToList();
            string? denyRowFilterSql = null;
            if (orderedDenies.Any(static c => c.RowFilters.Count > 0) && !TryBuildRowFilter([], orderedDenies, dialect, out denyRowFilterSql))
            {
                return RowFilterNotEvaluable(table, BuildExplicitRestrictions(dConsents, callerScopes, denyNotEvaluable: true));
            }

            var denyRecipe = denyRowFilterSql is null
                ? null
                : new ConsentRowFilterRecipe(
                    [],
                    orderedDenies.Where(static c => c.RowFilters.Count > 0).Select(static c => c.RowFilters).ToList());
            return BuildConsentMissingDecision(
                table,
                activeConsents,
                orderedDenies,
                denyColAccess,
                denyHardCols,
                denyMaskedCols,
                denyRowFilterSql,
                denyRecipe,
                BuildExplicitRestrictions(dConsents, callerScopes, denyNotEvaluable: false),
                dialect,
                isHiddenTable,
                now,
                userSid,
                subjectGroupSids,
                allUserSids,
                callerScopes);
        }

        // Check for Column Hard-DENYs and Mask rules in D
        var (hardDeniedColumns, maskedOnlyColumns) = CollectDenyColumnRules(dConsents, callerScopes);

        // Rule 3: Column Access Levels (Bounded by row-filter scope to prevent consent-blending privilege escalation)
        // SEC H-11: The effective level of a column is computed over ALL allow consents, not only over the consents that
        // mention the column. A consent without a rule for a column contributes "Deny" for that column (unless it has no
        // column rules at all, which means "all columns Clear"). Allow consents are grouped by their row filter:
        //   - rows of the same filter group are visible through every consent of that group -> maximum within the group
        //   - rows of different filter groups are only visible through their own group -> minimum across groups
        //   - if an unconstrained (no row filter) consent exists, rows outside every filter are visible through the
        //     unconstrained consents only -> their maximum is the bound for the whole result
        // This prevents a column released by consent B (rows US) from becoming Clear for the rows of consent A (rows EU).
        var allReferencedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in applicable)
        {
            foreach (var cr in c.ColumnRules)
            {
                allReferencedColumns.Add(cr.ColumnName);
            }
        }

        bool isMetricView = tableMetadata?.Table.ObjectKind == DiscoveryObjectKind.MetricView;
        if (tableMetadata != null && (isMetricView || applicable.Any(c => c.IsPatternGrant)))
        {
            foreach (var col in tableMetadata.Columns)
            {
                allReferencedColumns.Add(col.ColumnName);
            }
        }

        var unconstrainedConsents = aConsents.Where(c => c.RowFilters.Count == 0 && c.RowScope.Count == 0).ToList();
        var rowConstrainedGroups = unconstrainedConsents.Count > 0
            ? new List<List<Consent>>()
            : BuildRowFilterGroups(aConsents);

        var columnAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        bool hasConcreteUnconstrainedAllow = aConsents.Any(c => !c.IsPatternGrant && c.ColumnRules.Count == 0);
        foreach (var column in allReferencedColumns)
        {
            if (hardDeniedColumns.Contains(column))
            {
                columnAccess[column] = ColumnAccessLevel.Deny;
                continue;
            }

            var metaCol = tableMetadata?.GetColumn(column);
            if (isMetricView && (metaCol is null || metaCol.DiscoveryHidden || metaCol.Role is null))
            {
                columnAccess[column] = ColumnAccessLevel.Deny;
                continue;
            }

            if (metaCol?.DiscoveryHidden == true && !hasConcreteUnconstrainedAllow)
            {
                bool hasConcreteColumnAllow = aConsents.Any(c =>
                    !c.IsPatternGrant &&
                    c.ColumnRules.Any(r =>
                        string.Equals(r.ColumnName, column, StringComparison.OrdinalIgnoreCase) &&
                        r.AccessLevel > ColumnAccessLevel.Deny &&
                        RuleAppliesToScopes(r, callerScopes)));
                if (!hasConcreteColumnAllow)
                {
                    columnAccess[column] = ColumnAccessLevel.Deny;
                    continue;
                }
            }

            bool requireExplicitRule = isMetricView && metaCol?.Role == MetricViewColumnRole.Measure;
            var level = ResolveColumnLevel(column, unconstrainedConsents, rowConstrainedGroups, callerScopes, requireExplicitRule);

            if (maskedOnlyColumns.Contains(column) && level == ColumnAccessLevel.Clear)
            {
                level = ColumnAccessLevel.Mask;
            }

            if (level == ColumnAccessLevel.Clear &&
                tableMetadata != null &&
                TableAccessDecision.IsCatalogSensitive(column, tableMetadata))
            {
                bool hasConcreteOrExplicitClear = aConsents.Any(c =>
                    !c.IsPatternGrant
                        ? GetConsentColumnLevel(c, column, callerScopes, requireExplicitRule) == ColumnAccessLevel.Clear
                        : c.ColumnRules.Any(r =>
                            string.Equals(r.ColumnName, column, StringComparison.OrdinalIgnoreCase) &&
                            r.AccessLevel == ColumnAccessLevel.Clear &&
                            RuleAppliesToScopes(r, callerScopes)));
                if (!hasConcreteOrExplicitClear)
                {
                    level = ColumnAccessLevel.Mask;
                }
            }

            columnAccess[column] = level;
        }

        // Rule 4: Row Predicate resolution delegated to dedicated IRowFilterSqlBuilder
        if (!TryBuildRowFilter(aConsents, dConsents, dialect, out var rowFilterSql))
        {
            var denyNotEvaluable = dConsents.Any(static c => c.RowFilters.Count > 0)
                && !TryBuildRowFilter([], dConsents, dialect, out _);
            return RowFilterNotEvaluable(table, BuildExplicitRestrictions(dConsents, callerScopes, denyNotEvaluable));
        }

        // SEC H-11: Columns without any explicit rule (e.g. 'ssn' when only 'name' is mentioned) default to Clear only if
        // the same union semantics yield Clear for an unmentioned column, i.e. every row of the result is visible through
        // at least one allow consent without column rules. Previously a single row-constrained consent without column
        // rules released every unmentioned column for the rows of all other consents.
        bool hasUnconstrainedColumnAllow = !isMetricView &&
            ResolveColumnLevel(column: null, unconstrainedConsents, rowConstrainedGroups, callerScopes) == ColumnAccessLevel.Clear;

        // WP-X0l: the same inputs that produced the text, for the typed row policy (and for the decision cache).
        var recipe = rowFilterSql is null
            ? null
            : new ConsentRowFilterRecipe(
                aConsents.Select(static c => c.RowFilters).ToList(),
                dConsents.Where(static c => c.RowFilters.Count > 0).Select(static c => c.RowFilters).ToList());

        var scopeClearance = ComputeScopeClearance(columnAccess, callerScopes, unconstrainedConsents, rowConstrainedGroups);

        var (grants, reasons) = BuildGrantTrace(aConsents, dConsents, columnAccess, hardDeniedColumns, maskedOnlyColumns, callerScopes);

        return TableAccessDecision.Allowed(table, columnAccess, rowFilterSql, hasUnconstrainedColumnAllow)
            with
            {
                ConsentFilterRecipe = recipe,
                ExplicitRestrictions = BuildExplicitRestrictions(dConsents, callerScopes, denyNotEvaluable: false),
                ScopeClearance = scopeClearance,
                Grants = grants,
                Reasons = reasons
            };
    }

    /// <summary>
    /// Renders the combined row filter. A stored filter that cannot be rendered (an operator, a JSON value or a value shape the builder
    /// does not accept) yields <c>false</c>: the caller denies the decision instead of running the query without the filter or failing it.
    /// Only the exception type is logged, never the stored value.
    /// </summary>
    private bool TryBuildRowFilter(IReadOnlyList<Consent> aConsents, IReadOnlyList<Consent> dConsents, DatabaseDialect dialect, out string? rowFilterSql)
    {
        try
        {
            rowFilterSql = _sqlBuilder.BuildCombinedRowFilter(aConsents, dConsents, dialect);
            return true;
        }
        catch (InvalidOperationException ex)
        {
            _logger?.LogError("A consent row filter could not be rendered ({ExceptionType}); access is denied for this decision.", ex.GetType().Name);
            rowFilterSql = null;
            return false;
        }
    }

    private static ExplicitRestrictions BuildExplicitRestrictions(
        IReadOnlyList<Consent> dConsents,
        IReadOnlySet<string>? callerScopes,
        bool denyNotEvaluable)
    {
        var (denied, masked) = CollectDenyColumnRules(dConsents, callerScopes);
        return ExplicitRestrictions.Create(
            denied,
            masked,
            dConsents.OrderBy(static c => c.Id).Where(static c => c.RowFilters.Count > 0).Select(static c => c.RowFilters),
            denyNotEvaluable);
    }

    private static TableAccessDecision RowFilterNotEvaluable(TableIdentifier table, ExplicitRestrictions restrictions) =>
        TableAccessDecision.Denied(table, "Access denied: a row filter of an applicable grant cannot be evaluated.") with
        {
            DenialKind = TableAccessDenialKind.Policy,
            ExplicitRestrictions = restrictions,
            Reasons = [new DecisionReason(DecisionStep.DefaultDeny, RowFilterNotEvaluableCode, "RowFilter", null)]
        };

    private static GrantSourceKind MapGrantSourceKind(Consent consent) => consent.GrantSource switch
    {
        ConsentGrantSource.AccessProfile => GrantSourceKind.AccessProfile,
        ConsentGrantSource.Owner => GrantSourceKind.Owner,
        ConsentGrantSource.Bulk => GrantSourceKind.Bulk,
        ConsentGrantSource.Declarative => GrantSourceKind.Declarative,
        ConsentGrantSource.AccessPlan => GrantSourceKind.AccessPlan,
        ConsentGrantSource.OpenMetadataSync => GrantSourceKind.OpenMetadataSync,
        _ => GrantSourceKind.ConsentRequest
    };

    private static (HashSet<string> HardDeniedColumns, HashSet<string> MaskedOnlyColumns) CollectDenyColumnRules(
        IReadOnlyList<Consent> dConsents,
        IReadOnlySet<string>? callerScopes)
    {
        var hardDeniedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var maskedOnlyColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in dConsents)
        {
            foreach (var colRule in c.ColumnRules)
            {
                if (!RuleAppliesToScopes(colRule, callerScopes))
                {
                    continue;
                }

                if (colRule.AccessLevel == ColumnAccessLevel.Deny)
                {
                    hardDeniedColumns.Add(colRule.ColumnName);
                }
                else if (colRule.AccessLevel == ColumnAccessLevel.Mask)
                {
                    maskedOnlyColumns.Add(colRule.ColumnName);
                }
            }
        }

        return (hardDeniedColumns, maskedOnlyColumns);
    }

    [Autheris.Application.Policy.Explain.TracesMechanism(Autheris.Domain.Model.DecisionTraceMechanism.RowFilter)]
    private (IReadOnlyList<DecisionGrantRef> Grants, IReadOnlyList<DecisionReason> Reasons) BuildGrantTrace(
        IReadOnlyList<Consent> aConsents,
        IReadOnlyList<Consent> dConsents,
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        HashSet<string> hardDeniedColumns,
        HashSet<string> maskedOnlyColumns,
        IReadOnlySet<string>? callerScopes)
    {
        var orderedAllows = aConsents.OrderBy(c => c.Id).ToList();
        var orderedDenies = dConsents.OrderBy(c => c.Id).ToList();

        var grants = orderedAllows
            .Select(c => new DecisionGrantRef(c.Id.ToString("D"), MapGrantSourceKind(c), c.ValidFrom, c.EffectiveValidTo(_grantLimits)))
            .ToList();

        var reasons = new List<DecisionReason>(orderedAllows.Count + columnAccess.Count);
        foreach (var c in orderedAllows)
        {
            reasons.Add(new DecisionReason(DecisionStep.Grant, "GRANT_ALLOW", MapGrantSourceKind(c).ToString(), c.Id.ToString("D")));
        }

        AppendExplicitDenyReasons(reasons, orderedDenies, columnAccess, hardDeniedColumns, maskedOnlyColumns, callerScopes);

        foreach (var c in orderedAllows)
        {
            foreach (var rf in c.RowFilters.OrderBy(f => f.Id))
            {
                reasons.Add(new DecisionReason(DecisionStep.Narrowing, "ROW_FILTER", "RowFilter", rf.Id.ToString("D"), rf.ColumnName));
            }
        }

        foreach (var col in columnAccess.Keys.OrderBy(k => k, StringComparer.Ordinal))
        {
            var level = columnAccess[col];
            if (level == ColumnAccessLevel.Deny && !hardDeniedColumns.Contains(col))
            {
                reasons.Add(new DecisionReason(DecisionStep.Narrowing, "COLUMN_DENY", "Consent", null, col));
            }
            else if (level == ColumnAccessLevel.Mask && !maskedOnlyColumns.Contains(col))
            {
                reasons.Add(new DecisionReason(DecisionStep.Narrowing, "COLUMN_MASK", "Consent", null, col));
            }
        }

        return (grants, reasons);
    }

    private static void AppendExplicitDenyReasons(
        List<DecisionReason> reasons,
        IReadOnlyList<Consent> orderedDenies,
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        HashSet<string> hardDeniedColumns,
        HashSet<string> maskedOnlyColumns,
        IReadOnlySet<string>? callerScopes)
    {
        foreach (var c in orderedDenies.Where(d => d.RowFilters.Count > 0))
        {
            foreach (var rf in c.RowFilters.OrderBy(f => f.Id))
            {
                reasons.Add(new DecisionReason(DecisionStep.ExplicitDeny, "ROW_DENY", "RowFilter", rf.Id.ToString("D"), rf.ColumnName));
            }
        }

        foreach (var col in columnAccess.Keys.OrderBy(k => k, StringComparer.Ordinal))
        {
            var level = columnAccess[col];
            if (level == ColumnAccessLevel.Deny && hardDeniedColumns.Contains(col))
            {
                var denyConsent = orderedDenies.FirstOrDefault(d => d.ColumnRules.Any(r =>
                    RuleAppliesToScopes(r, callerScopes)
                    && string.Equals(r.ColumnName, col, StringComparison.OrdinalIgnoreCase)
                    && r.AccessLevel == ColumnAccessLevel.Deny));
                reasons.Add(new DecisionReason(
                    DecisionStep.ExplicitDeny,
                    "COLUMN_DENY",
                    "Consent",
                    denyConsent?.Id.ToString("D"),
                    col));
            }
            else if (level == ColumnAccessLevel.Mask && maskedOnlyColumns.Contains(col))
            {
                reasons.Add(new DecisionReason(DecisionStep.ExplicitDeny, "COLUMN_MASK", "Consent", null, col));
            }
        }
    }

    /// <summary>
    /// 143 (143 D-5/A-2):<c>null</c> for an unrestricted caller; otherwise the restricted scopes held and the columns for which
    /// a rule supplies a scope-specific <c>Clear</c> for every held scope (same grouping as rule 3), intersected with the columns whose level in
    /// the same decision is <c>Clear</c>. Fails closed: any exception yields a clearance with a held marker and no cleared column.
    /// </summary>
    private RestrictedScopeClearance? ComputeScopeClearance(
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        IReadOnlySet<string>? callerScopes,
        IReadOnlyList<Consent> unconstrainedConsents,
        IReadOnlyList<List<Consent>> rowConstrainedGroups)
    {
        try
        {
            var held = _restrictedScopes.HeldBy(callerScopes);
            if (held.Count == 0)
            {
                return null;
            }

            var cleared = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (column, level) in columnAccess)
            {
                if (level != ColumnAccessLevel.Clear)
                {
                    continue;
                }

                if (held.All(scope => SuppliesScopeClear(column, scope, callerScopes!, unconstrainedConsents, rowConstrainedGroups)))
                {
                    cleared.Add(column);
                }
            }

            return new RestrictedScopeClearance(new HashSet<string>(held, StringComparer.OrdinalIgnoreCase), cleared);
        }
        catch (Exception ex)
        {
            // Log the type only: the message may carry scope names or rule content.
            _logger?.LogError("Restricted-scope clearance failed ({ExceptionType}); sensitive columns are masked for this decision.", ex.GetType().Name);
            return new RestrictedScopeClearance(FailClosedMarker(), new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        }
    }

    private HashSet<string> FailClosedMarker()
    {
        try
        {
            var scopes = _restrictedScopes.Scopes;
            if (scopes.Count > 0)
            {
                return new HashSet<string>(scopes, StringComparer.OrdinalIgnoreCase);
            }
        }
        catch (Exception)
        {
            // Fall through to the default list: the marker only has to be non-empty.
        }

        return new HashSet<string>(RestrictedScopePolicy.Default.Scopes, StringComparer.OrdinalIgnoreCase);
    }

    private static bool SuppliesScopeClear(
        string column,
        string restrictedScope,
        IReadOnlySet<string> callerScopes,
        IReadOnlyList<Consent> unconstrainedConsents,
        IReadOnlyList<List<Consent>> rowConstrainedGroups)
    {
        if (unconstrainedConsents.Count > 0)
        {
            return unconstrainedConsents.Any(c => ConsentSuppliesScopeClear(c, column, restrictedScope, callerScopes));
        }

        return rowConstrainedGroups.Count > 0
            && rowConstrainedGroups.All(group => group.Any(c => ConsentSuppliesScopeClear(c, column, restrictedScope, callerScopes)));
    }

    /// <summary>
    /// A rule supplies the scope <c>Clear</c> only when it is a <c>Clear</c> rule of this column that applies to the raw caller scopes and lists a
    /// scope the caller holds (ordinal-ignore-case) whose bare name is the restricted scope (A-2 i-iii). A consent without column rules supplies nothing.
    /// </summary>
    private static bool ConsentSuppliesScopeClear(Consent consent, string column, string restrictedScope, IReadOnlySet<string> callerScopes) =>
        consent.ColumnRules.Any(r =>
            r.AccessLevel == ColumnAccessLevel.Clear
            && string.Equals(r.ColumnName, column, StringComparison.OrdinalIgnoreCase)
            && IsScopeSpecific(r)
            && RuleAppliesToScopes(r, callerScopes)
            && r.ApplicableScopes.Any(a => callerScopes.Contains(a)
                && string.Equals(ScopeNames.ToBareName(a), restrictedScope, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// SEC (Low): Cache lifetime of a consent decision. Bounded by the earliest <c>EffectiveValidTo</c>(after the read-time clamp of individual grants) of the consents the decision
    /// was derived from, so an expired consent is never served from the cache.
    /// </summary>
    public static TimeSpan ComputeDecisionCacheTtl(bool isHighlySensitive, IReadOnlyList<Consent> consents, DateTimeOffset now, IIndividualGrantLimits limits)
    {
        var ttl = isHighlySensitive
            ? TimeSpan.FromSeconds(60)
            : TimeSpan.FromMinutes(10);

        if (consents == null || consents.Count == 0)
        {
            return ttl;
        }

        var earliestExpiry = consents
            .Where(c => c.EffectiveValidTo(limits) > now && c.ValidFrom <= now)
            .Select(c => c.EffectiveValidTo(limits) - now)
            .DefaultIfEmpty(ttl)
            .Min();

        // POL-8: If there is an upcoming scheduled DENY consent (ValidFrom > now),
        // the cache TTL of an ALLOW decision must be bounded by ValidFrom - now so that the scheduled DENY takes effect on time!
        var earliestUpcomingDeny = consents
            .Where(c => c.Effect == ConsentEffect.Deny && !c.IsRevoked && c.ValidFrom > now)
            .Select(c => c.ValidFrom - now)
            .DefaultIfEmpty(ttl)
            .Min();

        var minWindow = earliestExpiry < earliestUpcomingDeny ? earliestExpiry : earliestUpcomingDeny;

        if (minWindow < ttl)
        {
            ttl = minWindow > TimeSpan.FromSeconds(1) ? minWindow : TimeSpan.FromSeconds(1);
        }

        return ttl;
    }

    /// <summary>
    /// Groups the row-constrained allow consents for rule 3 (and the scope clearance). Consents share a group only when their typed row
    /// filters are structurally identical (<see cref="RowFilterFingerprint"/>, compared ordinally), because the maximum column level within a
    /// group is only sound when every consent of the group grants exactly the same rows. The legacy text was not such a key: every
    /// <c>USER_ATTRIBUTE</c> leaf renders as the constant <c>1 = 0</c> and the comparison ignored case ('EU' vs 'eu'), so consents with
    /// different row scopes merged and a column released by one consent became visible in the rows granted only by another.
    /// A consent whose filter has no fingerprint (an attribute leaf, a subquery or cross-source filter) always gets its own group;
    /// splitting a group can only lower the resulting level (minimum across groups), never raise it.
    /// </summary>
    private static List<List<Consent>> BuildRowFilterGroups(IReadOnlyList<Consent> allowConsents)
    {
        var groups = new List<List<Consent>>();
        var byFingerprint = new Dictionary<string, List<Consent>>(StringComparer.Ordinal);
        foreach (var consent in allowConsents)
        {
            var key = consent.RowScope.Count > 0 ? null : RowFilterFingerprint(consent.RowFilters);
            if (key == null)
            {
                groups.Add([consent]);
                continue;
            }

            if (!byFingerprint.TryGetValue(key, out var members))
            {
                members = new List<Consent>();
                byFingerprint[key] = members;
                groups.Add(members);
            }

            members.Add(consent);
        }

        return groups;
    }

    /// <summary>
    /// An exact, unambiguous (length-prefixed) fingerprint of a consent's typed row filter: per leaf the filter group, the value source, the column,
    /// the operator, the value type and the literal values, in their stored order. <c>null</c> when the filter cannot be fingerprinted safely:
    /// no leaf, a <c>USER_ATTRIBUTE</c> leaf (its rows depend on the caller's attribute values, not on stored text), a value source other than
    /// <c>LITERAL</c>, or a correlated subquery / cross-source set filter. Values are compared ordinally ('EU' and 'eu' are different rows).
    /// </summary>
    internal static string? RowFilterFingerprint(IReadOnlyList<ConsentRowFilter>? filters)
    {
        if (filters == null || filters.Count == 0)
        {
            return null;
        }

        var builder = new System.Text.StringBuilder();
        foreach (var filter in filters)
        {
            // The builders treat every source other than USER_ATTRIBUTE as a literal; only an explicit (or absent) LITERAL is fingerprinted here.
            if (filter == null
                || filter.FilterType != RowFilterType.SimpleColumnPredicate
                || (!string.IsNullOrEmpty(filter.ValueSource) && !string.Equals(filter.ValueSource, "LITERAL", StringComparison.OrdinalIgnoreCase)))
            {
                return null;
            }

            builder.Append('[').Append(filter.FilterGroup.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(']');
            AppendPart(builder, filter.ColumnName);
            AppendPart(builder, filter.Operator?.ToUpperInvariant());
            AppendPart(builder, filter.ValueType);
            AppendPart(builder, filter.ValueJson);
        }

        return builder.ToString();

        static void AppendPart(System.Text.StringBuilder sb, string? part)
        {
            if (part == null)
            {
                sb.Append("-1:");
                return;
            }

            sb.Append(part.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(':').Append(part);
        }
    }

    private static ColumnAccessLevel ResolveColumnLevel(
        string? column,
        IReadOnlyList<Consent> unconstrainedConsents,
        IReadOnlyList<List<Consent>> rowConstrainedGroups,
        IReadOnlySet<string>? callerScopes = null,
        bool requireExplicitRule = false)
    {
        if (unconstrainedConsents.Count > 0)
        {
            // Rows outside every row filter are visible only through the unconstrained consents.
            var maxLevel = unconstrainedConsents.Max(c => GetConsentColumnLevel(c, column, callerScopes, requireExplicitRule));
            return maxLevel is ColumnAccessLevel.Deny or ColumnAccessLevel.Mask or ColumnAccessLevel.Clear
                ? maxLevel
                : ColumnAccessLevel.Deny;
        }

        if (rowConstrainedGroups.Count == 0)
        {
            return ColumnAccessLevel.Deny;
        }

        var result = ColumnAccessLevel.Clear;
        foreach (var group in rowConstrainedGroups)
        {
            var rawGroupLevel = group.Max(c => GetConsentColumnLevel(c, column, callerScopes, requireExplicitRule));
            var groupLevel = rawGroupLevel is ColumnAccessLevel.Deny or ColumnAccessLevel.Mask or ColumnAccessLevel.Clear
                ? rawGroupLevel
                : ColumnAccessLevel.Deny;
            if (groupLevel < result)
            {
                result = groupLevel;
            }
        }

        return result;
    }

    /// <summary>
    /// Shared column level semantics for one consent (issue #116): base rules apply to all callers and scope rules can only
    /// tighten them; a column with only scope rules is Deny for callers that hold none of the listed scopes.
    /// </summary>
    internal static ColumnAccessLevel ResolveConsentColumnLevel(Consent consent, string? column, IReadOnlySet<string>? callerScopes = null)
        => GetConsentColumnLevel(consent, column, callerScopes);

    /// <summary>
    /// True when the rule applies to a caller with <paramref name="callerScopes"/>: an unscoped rule always, a scope-specific rule
    /// only when the caller holds one of its scopes (no scopes = does not apply).
    /// </summary>
    internal static bool RuleAppliesToScopes(ConsentColumnRule rule, IReadOnlySet<string>? callerScopes)
        => !IsScopeSpecific(rule) || (callerScopes is { Count: > 0 } && rule.ApplicableScopes.Any(callerScopes.Contains));

    /// <summary>True when the rule only applies to callers holding one of its listed scopes.</summary>
    internal static bool IsScopeSpecific(ConsentColumnRule rule)
        => rule.ApplicableScopes != null && rule.ApplicableScopes.Count > 0;

    private static ColumnAccessLevel GetConsentColumnLevel(
        Consent consent,
        string? column,
        IReadOnlySet<string>? callerScopes = null,
        bool requireExplicitRule = false)
    {
        if (consent.ColumnRules.Count == 0)
        {
            return requireExplicitRule ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear;
        }

        if (column == null)
        {
            return ColumnAccessLevel.Deny;
        }

        var matchingRules = consent.ColumnRules
            .Where(cr => string.Equals(cr.ColumnName, column, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (matchingRules.Count == 0)
        {
            return !requireExplicitRule && consent.IsPatternGrant && consent.ColumnSetMode == ColumnSetMode.AllNonHidden
                ? ColumnAccessLevel.Clear
                : ColumnAccessLevel.Deny;
        }

        var baseRules = matchingRules
            .Where(r => r.ApplicableScopes == null || r.ApplicableScopes.Count == 0)
            .ToList();

        var scopeRules = matchingRules
            .Where(r => r.ApplicableScopes != null && r.ApplicableScopes.Count > 0)
            .ToList();

        ColumnAccessLevel effectiveLevel;
        if (baseRules.Count > 0)
        {
            var raw = baseRules.Max(r => r.AccessLevel);
            effectiveLevel = Enum.IsDefined(raw) ? raw : ColumnAccessLevel.Deny;
            if (callerScopes != null && callerScopes.Count > 0)
            {
                foreach (var sr in scopeRules)
                {
                    // Monotonic hardening: with a base rule, scope rules can ONLY tighten the access level.
                    if (sr.ApplicableScopes.Any(callerScopes.Contains) && sr.AccessLevel < effectiveLevel)
                    {
                        effectiveLevel = sr.AccessLevel;
                    }
                }
            }
        }
        else
        {
            // Fail closed (issue #116): without a rule that applies to all scopes the column stays denied for every
            // caller whose scopes are not listed. A scope-only rule defines the level only for callers holding that scope
            // (the strictest matching rule wins); it never opens the column for other scopes.
            effectiveLevel = ColumnAccessLevel.Deny;
            if (callerScopes != null && callerScopes.Count > 0)
            {
                var matched = scopeRules
                    .Where(sr => sr.ApplicableScopes.Any(callerScopes.Contains))
                    .Select(sr => Enum.IsDefined(sr.AccessLevel) ? sr.AccessLevel : ColumnAccessLevel.Deny)
                    .ToList();
                if (matched.Count > 0)
                {
                    effectiveLevel = matched.Min();
                }
            }
        }

        return effectiveLevel;
    }

    /// <summary>
    /// The single applicability predicate of the access decision: active at <paramref name="now"/>, for the table and
    /// granted to the caller. The access explanation reuses it so it never reads a consent the decision ignores (#158).
    /// </summary>
    internal static bool IsApplicable(
        Consent consent,
        TableIdentifier table,
        DateTimeOffset now,
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<string> userRoles,
        IReadOnlySet<Sid>? allUserSids,
        IIndividualGrantLimits limits) =>
        consent.GrantKind == PermissionGrantKind.Data &&
        consent.IsActive(now, limits) &&
        IsTableTargetMatch(consent, table) &&
        IsSubjectMatch(consent, userSid, subjectGroupSids, allUserSids);

    internal static bool IsTableTargetMatch(Consent consent, TableIdentifier table)
    {
        if (!consent.IsPatternGrant)
        {
            return consent.TableIdentifier == table;
        }

        return Autheris.Application.Policy.RowScopes.ObjectPatternMatcher.TryParse(consent.ObjectPattern, out var matcher, out _) &&
               matcher!.Matches(table);
    }

    private TableAccessDecision BuildConsentMissingDecision(
        TableIdentifier table,
        IReadOnlyList<Consent> activeConsents,
        IReadOnlyList<Consent> orderedDenies,
        Dictionary<string, ColumnAccessLevel> denyColAccess,
        HashSet<string> denyHardCols,
        HashSet<string> denyMaskedCols,
        string? denyRowFilterSql,
        ConsentRowFilterRecipe? denyRecipe,
        ExplicitRestrictions explicitRestrictions,
        DatabaseDialect dialect,
        bool isHiddenTable,
        DateTimeOffset now,
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<Sid>? allUserSids,
        IReadOnlySet<string>? callerScopes)
    {
        var denyRowPolicy = Autheris.Application.Policy.RowScopes.RowScopeDenyPolicyBuilder.TryBuildTypedDenyRowPolicy(denyRecipe, dialect);

        var clampedConsent = activeConsents
            .Where(c => c.GrantKind == PermissionGrantKind.Data &&
                        c.Effect == ConsentEffect.Allow &&
                        (c.WriteRules.Count == 0 || c.ColumnRules.Count > 0) &&
                        IsTableTargetMatch(c, table) &&
                        !(isHiddenTable && c.IsPatternGrant) &&
                        !c.IsRevoked &&
                        c.ValidFrom <= now &&
                        now < c.ValidTo &&
                        now >= c.EffectiveValidTo(_grantLimits) &&
                        IsSubjectMatch(c, userSid, subjectGroupSids, allUserSids))
            .OrderByDescending(c => c.EffectiveValidTo(_grantLimits))
            .FirstOrDefault();

        var defaultDenyReason = clampedConsent != null
            ? new DecisionReason(DecisionStep.DefaultDeny, "GRANT_EXPIRED", MapGrantSourceKind(clampedConsent).ToString(), clampedConsent.Id.ToString("D"))
            : new DecisionReason(DecisionStep.DefaultDeny, "NO_GRANT", "Consent", null);
        var missingReasons = new List<DecisionReason> { defaultDenyReason };
        AppendExplicitDenyReasons(missingReasons, orderedDenies, denyColAccess, denyHardCols, denyMaskedCols, callerScopes);

        var reason = clampedConsent != null
            ? $"Zero Trust: No active ALLOW consent granted to subject (consent expired on {clampedConsent.EffectiveValidTo(_grantLimits):yyyy-MM-dd} due to maximum duration clamp)."
            : "Zero Trust: No active ALLOW consent granted to subject.";

        return TableAccessDecision.Denied(table, reason) with
        {
            DenialKind = TableAccessDenialKind.ConsentMissing,
            ColumnAccess = denyColAccess,
            CombinedRowFilterSql = denyRowFilterSql,
            RowPolicy = denyRowPolicy,
            ConsentFilterRecipe = denyRecipe,
            ExplicitRestrictions = explicitRestrictions,
            Reasons = missingReasons
        };
    }

    private static bool IsSubjectMatch(
        Consent consent,
        Sid userSid,
        IReadOnlySet<Sid> subjectGroupSids,
        IReadOnlySet<Sid>? allUserSids = null) =>
        consent.Effect == ConsentEffect.Deny
            ? Autheris.Application.Policy.GranteeMatcher.MatchesRestriction(
                consent.GranteeType, consent.GranteeSid, userSid, subjectGroupSids, allUserSids)
            : Autheris.Application.Policy.GranteeMatcher.MatchesGrant(consent.GranteeType, consent.GranteeSid, userSid, subjectGroupSids, allUserSids);
}
