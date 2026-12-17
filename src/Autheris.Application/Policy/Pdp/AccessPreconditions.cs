namespace Autheris.Application.Policy.Pdp;

using System;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Security;

/// <summary>The subject preconditions the decision point checks before any policy runs (fail closed).</summary>
internal static class AccessPreconditions
{
    internal const string VirtualFilterIdentityMessage =
        VirtualFilterErrorCodes.EnforcementUnavailable + ": Virtual Filters are configured but the caller has no subject identity.";

    /// <summary>No subject, an unauthenticated subject without the consent bypass, or an authenticated subject without a user SID.</summary>
    internal static bool IsIdentityIncomplete([NotNullWhen(false)] SecurityPrincipalContext? subject, bool consentBypassed) =>
        subject is null
        || (!subject.IsAuthenticated && !consentBypassed)
        || (subject.IsAuthenticated && string.IsNullOrWhiteSpace(subject.UserSid.Value));

    /// <summary>
    /// Under the consent bypass a caller without a user SID reads as a synthetic subject that matches no Virtual Filter grantee, so the
    /// filters cannot be applied: when any Virtual Filter profile exists the read is denied instead of running unfiltered, on every channel.
    /// </summary>
    internal static async ValueTask<bool> VirtualFiltersUnenforceableAsync(
        SecurityPrincipalContext subject, AccessOperation operation, bool consentBypassed, IMandatoryRowFilterResolver filters, CancellationToken ct) =>
        consentBypassed && operation == AccessOperation.Read && !HasSubjectSid(subject) &&
        await filters.HasActiveProfilesAsync(ct).ConfigureAwait(false);

    /// <summary>Group resolution is incomplete, marked degraded or expired (a transient failure).</summary>
    internal static bool IsGroupResolutionDegraded(SecurityPrincipalContext subject, bool consentBypassed, DateTimeOffset now) =>
        (subject.IsAuthenticated && subject.GroupResolutionStatus != GroupResolutionStatus.Complete)
        || (!subject.IsAuthenticated && !consentBypassed && subject.GroupResolutionStatus != GroupResolutionStatus.Complete)
        || (subject.Principal != null && GroupResolutionClaims.IsMarkedDegraded(subject.Principal))
        || GroupResolutionClaims.HasAnyDegradedClaim(subject.Claims)
        || (subject.GroupsExpireAt is { } expiresAt && expiresAt <= now)
        || (subject.Principal != null && GroupResolutionClaims.IsExpired(subject.Principal, now));

    private static bool HasSubjectSid(SecurityPrincipalContext subject) =>
        subject.Principal is { } principal ? principal.GetUserSid() is not null : subject.IsAuthenticated;
}
