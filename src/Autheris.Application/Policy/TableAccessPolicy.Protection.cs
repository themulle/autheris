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
            var resolved = await _protectionProvider.GetAsync(query.Tenant, query.Metadata.Identifier, ct).ConfigureAwait(false);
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

        TenantAccessPolicy tenantPolicy;
        if (query.TenantPolicyPrefetch is { } policyPrefetch &&
            policyPrefetch.TryGet(query.Tenant, _timeProvider.GetUtcNow(), out var prefetchedPolicy))
        {
            tenantPolicy = prefetchedPolicy;
        }
        else if (_accessPolicySettings is not null)
        {
            try
            {
                tenantPolicy = await _accessPolicySettings.GetEffectiveAsync(query.Tenant, ct).ConfigureAwait(false);
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                return ProtectionUnavailableDecision(table);
            }
        }
        else
        {
            tenantPolicy = TenantAccessPolicy.FromDeploymentDefaults(query.Tenant, new Autheris.Domain.Options.AccessPolicyOptions());
        }

        var callerContext = BuildSecurityPrincipalContext(query, _timeProvider);
        var groupsComplete = callerContext.GroupResolutionStatus == GroupResolutionStatus.Complete;
        var isInternal = InternalAudienceResolver.IsInternal(
            callerContext,
            tenantPolicy.Internal,
            _realmRegistry,
            timeProvider: _timeProvider);
        var callerBaseline = isInternal ? ProtectionClass.Internal : ProtectionClass.Public;
        var baselineSatisfied = !effectiveTableClass.IsStricterThan(callerBaseline);

        var consentDecision = await ResolveConsentAsync(query, ct).ConfigureAwait(false);
        if (!consentDecision.IsAllowed && consentDecision.DenialKind == TableAccessDenialKind.ConsentDeny)
        {
            return consentDecision;
        }

        // Secret-class tables require an explicit two-approver unmask grant; owner grants do not bypass unmask resolution.
        var isSecretTable = effectiveTableClass == ProtectionClass.Secret;
        var hasActiveOwnerGrant = !isSecretTable
            && groupsComplete
            && consentDecision.IsAllowed
            && consentDecision.Grants.Any(static g => g.Source == GrantSourceKind.Owner);

        if (hasActiveOwnerGrant)
        {
            query = query with
            {
                Unmask = new UnmaskCoverageSource(static _ => ValueTask.FromResult(new UnmaskCoverage(wholeTable: true, UnmaskCoverage.None.Columns)))
            };
        }
        else if (query.Unmask is null)
        {
            var unmaskQuery = query;
            query = query with { Unmask = new UnmaskCoverageSource(c => ResolveUnmaskCoverageAsync(unmaskQuery, groupsComplete, c)) };
        }

        if (baselineSatisfied)
        {
            var columnAccess = ExtractExplicitColumnConstraints(consentDecision);
            var (denyRowFilterSql, denyOnlyRecipe) = BuildBaselineDenyRowFilter(consentDecision, query.Metadata);
            var baselineDecision = TableAccessDecision.Allowed(
                table,
                columnAccess,
                rowFilterSql: denyRowFilterSql,
                hasUnconstrainedColumnAllow: true) with
            {
                ConsentFilterRecipe = denyOnlyRecipe,
                PolicyEpoch = consentDecision.PolicyEpoch,
                CatalogEpoch = consentDecision.CatalogEpoch,
                Grants = consentDecision.IsAllowed ? consentDecision.Grants : [],
                Reasons = BuildBaselineReasons(effectiveTableClass, consentDecision)
            };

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

    private static ProtectionClass RollupEffectiveTableClass(EffectiveProtection protection)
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

    private static Dictionary<string, ColumnAccessLevel> ExtractExplicitColumnConstraints(TableAccessDecision consentDecision)
    {
        var result = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var reason in consentDecision.Reasons)
        {
            if (reason.Step != DecisionStep.ExplicitDeny || string.IsNullOrWhiteSpace(reason.Column))
            {
                continue;
            }

            if (string.Equals(reason.Code, "COLUMN_DENY", StringComparison.Ordinal))
            {
                result[reason.Column] = ColumnAccessLevel.Deny;
            }
            else if (string.Equals(reason.Code, "COLUMN_MASK", StringComparison.Ordinal) &&
                     (!result.TryGetValue(reason.Column, out var existing) || existing != ColumnAccessLevel.Deny))
            {
                result[reason.Column] = ColumnAccessLevel.Mask;
            }
        }

        if (!consentDecision.IsAllowed && consentDecision.Grants.Count == 0)
        {
            foreach (var (column, level) in consentDecision.ColumnAccess)
            {
                if (level == ColumnAccessLevel.Deny)
                {
                    result[column] = ColumnAccessLevel.Deny;
                }
                else if (level == ColumnAccessLevel.Mask &&
                         (!result.TryGetValue(column, out var existing) || existing != ColumnAccessLevel.Deny))
                {
                    result[column] = ColumnAccessLevel.Mask;
                }
            }
        }

        return result;
    }

    private static (string? RowFilterSql, ConsentRowFilterRecipe? Recipe) BuildBaselineDenyRowFilter(
        TableAccessDecision consentDecision,
        TableMetadata metadata)
    {
        if (metadata.IsDelegatedSource ||
            consentDecision.ConsentFilterRecipe?.Deny is not { Count: > 0 } denyFilterGroups)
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
            ResolvedTenant = query.Tenant,
            GroupSids = query.GroupSids,
            GroupResolutionStatus = groupStatus,
            GroupsExpireAt = groupsExpireAt,
            TenantRoles = new HashSet<string>(query.Roles, StringComparer.OrdinalIgnoreCase),
            ClusterRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            AuthenticationScheme = principal?.Identity?.AuthenticationType ?? "Token",
            IsAuthenticated = principal?.Identity?.IsAuthenticated ?? true,
            RealmKind = realmKind,
            ClientIp = query.ClientIp,
            Claims = query.Claims ?? principal?.Claims,
            Principal = principal
        };
    }
}
