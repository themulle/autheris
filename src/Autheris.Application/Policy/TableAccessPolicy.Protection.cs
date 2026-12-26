using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Identity;
using Autheris.Application.Policy.Protection;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Application.Policy;

public sealed partial class TableAccessPolicy
{
    private const string ProtectionUnavailableCode = "PROTECTION_UNAVAILABLE";
    private const string ProtectionClassGrantRequiredCode = "PROTECTION_CLASS_GRANT_REQUIRED";
    private const string ProtectionBaselineAllowCode = "PROTECTION_BASELINE_ALLOW";
    private const string ProtectionGrantSatisfiedCode = "PROTECTION_GRANT_SATISFIED";

    private async ValueTask<(EffectiveProtection? Protection, TableAccessDecision? Failure)> ResolveProtectionSnapshotAsync(
        TableAccessQuery query,
        bool required,
        CancellationToken ct)
    {
        if (query.Protection is not null)
        {
            return (query.Protection, null);
        }

        if (_protectionProvider is null)
        {
            return (null, null);
        }

        try
        {
            var resolved = await _protectionProvider.GetAsync(query.Metadata.Identifier, ct).ConfigureAwait(false);
            return (resolved, null);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return required
                ? (null, ProtectionUnavailableDecision(query.Metadata.Identifier))
                : (null, null);
        }
    }

    private async Task<TableAccessDecision> EvaluateProtectionAndConsentAsync(
        TableAccessQuery query,
        EffectiveProtection? resolvedProtection,
        CancellationToken ct)
    {
        var table = query.Metadata.Identifier;
        var protection = resolvedProtection ?? DefaultConfidentialProtection(query.Metadata);
        var effectiveTableClass = RollupEffectiveTableClass(protection);

        AccessPolicy tenantPolicy;
        if (query.AccessPolicyPrefetch is { } policyPrefetch &&
            policyPrefetch.TryGet(_timeProvider.GetUtcNow(), out var prefetchedPolicy))
        {
            tenantPolicy = prefetchedPolicy;
        }
        else if (_accessPolicySettings is not null)
        {
            try
            {
                tenantPolicy = await _accessPolicySettings.GetEffectiveAsync(ct).ConfigureAwait(false);
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                return ProtectionUnavailableDecision(table);
            }
        }
        else
        {
            tenantPolicy = AccessPolicy.FromDeploymentDefaults(new Autheris.Domain.Options.AccessPolicyOptions());
        }

        var callerContext = BuildSecurityPrincipalContext(query, _timeProvider);
        var groupsComplete = callerContext.GroupResolutionStatus == GroupResolutionStatus.Complete;
        var isInternal = InternalAudienceResolver.IsInternal(
            callerContext,
            tenantPolicy.Internal,
            out var byEmployeeGroup,
            _realmRegistry, timeProvider: _timeProvider);
        var callerBaseline = isInternal ? ProtectionClass.Internal : ProtectionClass.Public;
        var baselineSatisfied = !effectiveTableClass.IsStricterThan(callerBaseline);
        if (query.Unmask is null && (!query.AllowOnly || AuthorizationHooksActive))
        {
            // Before the consent stage, which compiles grants with a row scope; an allow-only decision carries no column levels.
            var unmaskQuery = query;
            query = query with { Unmask = new UnmaskCoverageSource(c => ResolveUnmaskCoverageAsync(unmaskQuery, groupsComplete, c)) };
        }

        var consentDecision = await ResolveConsentAsync(query, ct).ConfigureAwait(false);
        // A denial that is final, that carries no kind (never trust a denied decision without one), or whose explicit DENY could not be
        // evaluated is returned as is; only a missing grant lets the baseline apply.
        if (!consentDecision.IsAllowed
            && (consentDecision.DenialKind is TableAccessDenialKind.ConsentDeny or TableAccessDenialKind.None
                || consentDecision.ExplicitRestrictions.DenyNotEvaluable))
        {
            return consentDecision;
        }

        var hasActiveOwnerGrant = groupsComplete
            && consentDecision.IsAllowed
            && consentDecision.Grants.Any(static g => g.Source == GrantSourceKind.Owner);

        if (hasActiveOwnerGrant)
        {
            query = query with
            {
                Unmask = new UnmaskCoverageSource(static _ => ValueTask.FromResult(new UnmaskCoverage(wholeTable: true, UnmaskCoverage.None.Columns)))
            };
        }

        if (baselineSatisfied)
        {
            IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess = consentDecision.ExplicitRestrictions.ToColumnAccess();
            var (denyRowFilterSql, denyOnlyRecipe) = BuildBaselineDenyRowFilter(consentDecision, query.Metadata);
            if (query.Metadata.Table.ObjectKind == DiscoveryObjectKind.MetricView)
            {
                // The baseline never grants a measure of a metric view: only a column rule of a consent does.
                columnAccess = WithClosedMetricViewMeasures(columnAccess, consentDecision, query.Metadata);
            }

            var baselineDecision = consentDecision.AsBaselineAllow(
                columnAccess, denyRowFilterSql, denyOnlyRecipe,
                ProtectionClassReads.GrantsOf(consentDecision, query, effectiveTableClass, callerContext, isInternal, byEmployeeGroup),
                BuildBaselineReasons(effectiveTableClass, consentDecision),
                BaselineScopeClearance(consentDecision, query));

            if (denyOnlyRecipe is not null)
            {
                baselineDecision = await WithTypedConsentPolicyAsync(baselineDecision, query, ct).ConfigureAwait(false);
            }

            baselineDecision = await ApplyClassificationAccessAsync(baselineDecision, query, ct).ConfigureAwait(false);
            return await ApplyProtectionMasksAsync(baselineDecision, query, protection, groupsComplete, ct).ConfigureAwait(false);
        }

        if (consentDecision.IsAllowed)
        {
            var grantedDecision = await ApplyClassificationAccessAsync(consentDecision, query, ct).ConfigureAwait(false);
            grantedDecision = await ApplyProtectionMasksAsync(grantedDecision, query, protection, groupsComplete, ct).ConfigureAwait(false);
            return grantedDecision with
            {
                Reasons =
                [
                    .. grantedDecision.Reasons,
                    new DecisionReason(DecisionStep.Protection, ProtectionGrantSatisfiedCode, "Protection", effectiveTableClass.ToCanonicalName())
                ]
            };
        }

        var message = $"{ProtectionClassGrantRequiredCode}: Table '{table.ToQualifiedName()}' requires a data grant for class '{effectiveTableClass.ToCanonicalName()}' (caller baseline '{callerBaseline.ToCanonicalName()}').";
        var deniedReasons = consentDecision.DeniedReasons.Count > 0
            ? consentDecision.DeniedReasons
            : [message];
        return TableAccessDecision.Denied(table, message) with
        {
            DenialKind = consentDecision.DenialKind,
            DeniedReasons = deniedReasons,
            PolicyEpoch = consentDecision.PolicyEpoch,
            CatalogEpoch = consentDecision.CatalogEpoch,
            Reasons =
            [
                new DecisionReason(DecisionStep.Protection, ProtectionClassGrantRequiredCode, "Protection", effectiveTableClass.ToCanonicalName()),
                .. consentDecision.Reasons
            ]
        };
    }

    /// <summary>
    /// The restricted-scope clearance of a baseline decision: the one the consent stage computed, else (no grant at all) a clearance that
    /// clears no column for a caller who holds a restricted scope, so a sensitive column is never in clear for such a caller on a baseline table.
    /// </summary>
    private RestrictedScopeClearance? BaselineScopeClearance(TableAccessDecision consentDecision, TableAccessQuery query)
    {
        if (consentDecision.ScopeClearance is { } computed)
        {
            return computed;
        }

        var held = _restrictedScopes.HeldBy(Autheris.Domain.Security.TokenAccessScope.GetScopeSet(query.Claims));
        return held.Count == 0
            ? null
            : new RestrictedScopeClearance(new HashSet<string>(held, StringComparer.OrdinalIgnoreCase), new HashSet<string>(StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The metric-view rule (D-MV-6) for a decision that the baseline admits: a measure column is open only where a column rule of a
    /// consent grants it explicitly; every other measure, and a column without a declared role, is denied.
    /// </summary>
    private static IReadOnlyDictionary<string, ColumnAccessLevel> WithClosedMetricViewMeasures(
        IReadOnlyDictionary<string, ColumnAccessLevel> columnAccess,
        TableAccessDecision consentDecision,
        TableMetadata metadata)
    {
        var result = new Dictionary<string, ColumnAccessLevel>(columnAccess, StringComparer.OrdinalIgnoreCase);
        foreach (var col in metadata.Columns)
        {
            if (col.Role == MetricViewColumnRole.Measure
                && consentDecision.IsAllowed
                && consentDecision.ColumnAccess.TryGetValue(col.ColumnName, out var granted)
                && granted is ColumnAccessLevel.Clear or ColumnAccessLevel.Mask)
            {
                result[col.ColumnName] = granted;
            }
            else if (col.Role is null || col.Role == MetricViewColumnRole.Measure)
            {
                result[col.ColumnName] = ColumnAccessLevel.Deny;
            }
        }

        return result;
    }

    internal static ProtectionClass RollupEffectiveTableClass(EffectiveProtection protection)
    {
        var current = protection.TableClass.NormalizeOrConfidential();
        foreach (var col in protection.Columns.Values)
        {
            current = ProtectionClassExtensions.Max(current, col.EffectiveClass.NormalizeOrConfidential());
        }

        return current;
    }

    internal static EffectiveProtection DefaultConfidentialProtectionInternal(TableMetadata metadata) =>
        DefaultConfidentialProtection(metadata);

    internal static bool AreGroupsComplete(TableAccessQuery query, TimeProvider timeProvider)
    {
        var principal = query.Principal;
        var hasPipelineMarker = principal?.Claims.Any(static c =>
            string.Equals(c.Type, GroupResolutionClaims.MarkerClaimType, StringComparison.Ordinal) &&
            string.Equals(c.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal)) == true;
        var groupStatus = hasPipelineMarker
            ? GroupResolutionClaims.Read(principal, timeProvider.GetUtcNow())
            : GroupResolutionStatus.Complete;
        return groupStatus == GroupResolutionStatus.Complete;
    }

    private static EffectiveProtection DefaultConfidentialProtection(TableMetadata metadata) =>
        new(
            Container: ContainerDefaults.Unassigned.Container,
            OwnerGroupSid: null,
            TableClass: ProtectionClass.Confidential,
            DeclaredTableClass: ProtectionClass.Confidential,
            TableMaskCategory: null,
            Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            Visibility: CatalogVisibilityMode.OnRequest);

    private static TableAccessDecision ProtectionUnavailableDecision(TableIdentifier table) =>
        TableAccessDecision.Denied(table, $"{ProtectionUnavailableCode}: Protection classification unavailable (fail-closed).") with
        {
            Reasons = [new DecisionReason(DecisionStep.Protection, ProtectionUnavailableCode, "Protection", null)],
            IsTransientFailure = true
        };

    private static (string? RowFilterSql, ConsentRowFilterRecipe? Recipe) BuildBaselineDenyRowFilter(
        TableAccessDecision consentDecision,
        TableMetadata metadata)
    {
        if (metadata.IsDelegatedSource ||
            consentDecision.ExplicitRestrictions.DenyRowFilters is not { Count: > 0 } denyFilterGroups)
        {
            return (null, null);
        }

        var denyRecipe = new ConsentRowFilterRecipe([], denyFilterGroups);
        if (consentDecision.Grants.Count == 0 && !string.IsNullOrWhiteSpace(consentDecision.CombinedRowFilterSql))
        {
            return (consentDecision.CombinedRowFilterSql, denyRecipe);
        }

        var syntheticDenies = denyFilterGroups
            .Select(static rf => new Consent
            {
                Effect = ConsentEffect.Deny,
                RowFilters = rf
            })
            .ToList();
        var sql = new Autheris.Application.Services.RowFilterSqlBuilder()
            .BuildCombinedRowFilter([], syntheticDenies, metadata.Dialect);
        return (sql, denyRecipe);
    }

    private static IReadOnlyList<DecisionReason> BuildBaselineReasons(ProtectionClass tableClass, TableAccessDecision consentDecision)
    {
        var reasons = new List<DecisionReason>
        {
            new(DecisionStep.Protection, ProtectionBaselineAllowCode, "Protection", tableClass.ToCanonicalName())
        };

        foreach (var reason in consentDecision.Reasons)
        {
            if (reason.Step == DecisionStep.ExplicitDeny)
            {
                reasons.Add(reason);
            }
        }

        return reasons;
    }

    private static SecurityPrincipalContext BuildSecurityPrincipalContext(TableAccessQuery query, TimeProvider timeProvider)
    {
        var principal = query.Principal;
        var realmKind = SecurityPrincipalContext.ReadPipelineRealmKind(principal);
        var hasPipelineMarker = principal?.Claims.Any(static c =>
            string.Equals(c.Type, GroupResolutionClaims.MarkerClaimType, StringComparison.Ordinal) &&
            string.Equals(c.Issuer, IdentityClaimIssuers.Pipeline, StringComparison.Ordinal)) == true;
        var groupStatus = hasPipelineMarker
            ? GroupResolutionClaims.Read(principal, timeProvider.GetUtcNow())
            : GroupResolutionStatus.Complete;
        var groupsExpireAt = GroupResolutionClaims.ReadExpiresAt(principal);
        return new SecurityPrincipalContext
        {
            UserSid = query.UserSid,
            GroupSids = query.GroupSids,
            GroupResolutionStatus = groupStatus,
            GroupsExpireAt = groupsExpireAt,
            Roles = new HashSet<string>(query.Roles, StringComparer.OrdinalIgnoreCase),
            AuthenticationScheme = principal?.Identity?.AuthenticationType ?? "Token",
            IsAuthenticated = principal?.Identity?.IsAuthenticated ?? true,
            RealmKind = realmKind,
            ClientIp = query.ClientIp,
            Claims = query.Claims ?? principal?.Claims,
            Principal = principal
        };
    }
}
