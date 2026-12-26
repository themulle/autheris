using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Identity;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

namespace Autheris.Application.Policy.Protection;

/// <summary>
/// Determines whether an authenticated caller satisfies the internal-audience definition
/// through verified Entra workforce tenant binding or membership in an employee group. Token facts come from
/// <see cref="IdentityFactsReader"/> only; this class never reads raw token claims.
/// </summary>
public static class InternalAudienceResolver
{
    public static bool IsInternal(
        SecurityPrincipalContext? subject,
        InternalAudiencePolicy? criterion,
        IIdentityRealmRegistry? realmRegistry = null,
        IdentityRealm? realm = null,
        TimeProvider? timeProvider = null) =>
        IsInternal(subject, criterion, out _, realmRegistry, realm, timeProvider);

    /// <summary>The same decision; <paramref name="byEmployeeGroup"/> says that an employee group (not the tenant) makes the caller internal.</summary>
    public static bool IsInternal(
        SecurityPrincipalContext? subject,
        InternalAudiencePolicy? criterion,
        out bool byEmployeeGroup,
        IIdentityRealmRegistry? realmRegistry = null,
        IdentityRealm? realm = null,
        TimeProvider? timeProvider = null)
    {
        byEmployeeGroup = false;
        if (subject is null || criterion is null || !subject.IsAuthenticated)
        {
            return false;
        }

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        if (!HasCompleteGroups(subject, now))
        {
            return false;
        }

        var facts = IdentityFactsReader.Read(subject);
        var resolvedRealm = realm ?? ResolveRealm(facts, realmRegistry);

        if (facts.IsGuest)
        {
            return false;
        }

        byEmployeeGroup = IsInEmployeeGroup(subject.GroupSids, criterion.EmployeeGroupSids);
        if (byEmployeeGroup)
        {
            return true;
        }

        var realmKind = resolvedRealm?.Kind
            ?? subject.RealmKind
            ?? SecurityPrincipalContext.ReadPipelineRealmKind(subject.Principal)
            ?? facts.PipelineRealmKind;

        if (realmKind != IdentityRealmKind.EntraWorkforce)
        {
            return false;
        }

        if (facts.TenantBoundEntraTenantId is not { } tenantId ||
            !MatchesTrustedTenantId(tenantId, criterion.TrustedIssuerTenantIds) ||
            !IssuerBelongsToRealm(facts.Issuer, resolvedRealm))
        {
            return false;
        }

        if (!HasValidatedAudience(facts.Audiences, resolvedRealm))
        {
            return false;
        }

        if (facts.SubjectKind == IdentitySubjectKind.ServicePrincipal)
        {
            return IsTrustedServicePrincipal(facts, criterion, resolvedRealm);
        }

        if (criterion.RequireMemberIndicator)
        {
            return string.Equals(facts.AccountType, "0", StringComparison.Ordinal);
        }

        return true;
    }

    private static bool HasCompleteGroups(SecurityPrincipalContext subject, DateTimeOffset now)
    {
        if (subject.GroupResolutionStatus != GroupResolutionStatus.Complete)
        {
            return false;
        }

        if (GroupResolutionClaims.HasAnyDegradedClaim(subject.Claims))
        {
            return false;
        }

        if (subject.GroupsExpireAt is { } expiresAt && expiresAt <= now)
        {
            return false;
        }

        if (subject.Principal is not null &&
            (GroupResolutionClaims.IsMarkedDegraded(subject.Principal) || GroupResolutionClaims.IsExpired(subject.Principal, now)))
        {
            return false;
        }

        return true;
    }

    private static IdentityRealm? ResolveRealm(IdentityFacts facts, IIdentityRealmRegistry? registry)
    {
        if (registry is null)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(facts.RealmId) && registry.GetRealm(facts.RealmId) is { } byId)
        {
            return byId;
        }

        return string.IsNullOrWhiteSpace(facts.Issuer) ? null : registry.ResolveRealmByIssuer(facts.Issuer);
    }

    private static bool IsInEmployeeGroup(IReadOnlySet<Sid> subjectGroups, IReadOnlyList<string> employeeGroupSids)
    {
        if (subjectGroups.Count == 0 || employeeGroupSids.Count == 0)
        {
            return false;
        }

        var configured = new HashSet<string>(employeeGroupSids.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()), StringComparer.OrdinalIgnoreCase);
        if (configured.Count == 0)
        {
            return false;
        }

        foreach (var groupSid in subjectGroups)
        {
            if (configured.Contains(groupSid.Value.Trim()))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesTrustedTenantId(Guid tokenTid, IReadOnlyList<string> trustedTenantIds)
    {
        foreach (var entry in trustedTenantIds)
        {
            if (Guid.TryParse(entry?.Trim(), out var trustedGuid) && trustedGuid != Guid.Empty && trustedGuid == tokenTid)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>A realm with configured issuers must list the token issuer; without a realm the tenant binding alone decides.</summary>
    private static bool IssuerBelongsToRealm(string? issuer, IdentityRealm? realm)
    {
        if (string.IsNullOrWhiteSpace(issuer))
        {
            return false;
        }

        if (realm is { Issuers.Count: > 0 })
        {
            var normalizedIss = TrimTrailingSlash(issuer);
            return realm.Issuers.Any(r =>
                !string.IsNullOrWhiteSpace(r) &&
                string.Equals(TrimTrailingSlash(r), normalizedIss, StringComparison.OrdinalIgnoreCase));
        }

        return true;
    }

    private static bool HasValidatedAudience(IReadOnlyList<string> audiences, IdentityRealm? realm)
    {
        if (audiences.Count == 0)
        {
            return false;
        }

        if (realm is { Audiences.Count: > 0 })
        {
            return audiences.Any(a => realm.Audiences.Contains(a, StringComparer.OrdinalIgnoreCase));
        }

        return true;
    }

    private static bool IsTrustedServicePrincipal(IdentityFacts facts, InternalAudiencePolicy criterion, IdentityRealm? realm)
    {
        if (criterion.TrustedServicePrincipalClientIds.Count == 0 || facts.HasConflictingClientIds || facts.ClientId is not { } clientId)
        {
            return false;
        }

        if (!criterion.TrustedServicePrincipalClientIds.Contains(clientId, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        return realm?.AllowedClientIds is not { Count: > 0 } allowed || allowed.Contains(clientId, StringComparer.OrdinalIgnoreCase);
    }

    private static string TrimTrailingSlash(string value) => value.Trim().TrimEnd('/');
}
