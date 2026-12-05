namespace Autheris.Application.Events.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;

/// <summary>Why a creator snapshot could not be captured.</summary>
public enum CdcSnapshotCaptureError
{
    None = 0,
    MissingSid,
    TooLarge,
    RestrictedScope,
    GroupsUnresolved
}

/// <summary>Why <see cref="CdcSubscriptionPrincipal.Evaluate"/> denied.</summary>
public enum CdcSnapshotDenial
{
    None = 0,
    Missing,
    Expired
}

/// <summary>Result of capturing the creator principal of a CDC webhook subscription.</summary>
public sealed record CdcSnapshotCapture(string? Sid, IReadOnlyList<string>? GroupSids, IReadOnlyList<string>? Roles, CdcSnapshotCaptureError Error)
{
    public bool IsSuccess => Error == CdcSnapshotCaptureError.None;
}

/// <summary>
/// Captures the creating admin's principal at subscription creation and rebuilds a minimal <see cref="ClaimsPrincipal"/> from it for
/// delivery-time authorisation. The tenant claim always comes from the subscription itself, never from the snapshot.
/// </summary>
public static class CdcSubscriptionPrincipal
{
    public const string AuthenticationType = "cdc-webhook-snapshot";
    public const string TenantClaimType = "tenant_id";

    public static CdcSnapshotCapture Capture(ClaimsPrincipal? admin, CdcWebhooksOptions options, IRestrictedScopePolicy? restrictedScopePolicy = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (admin is not null && restrictedScopePolicy is not null)
        {
            var callerScopes = TokenAccessScope.GetScopeSet(admin);
            if (restrictedScopePolicy.HeldBy(callerScopes).Count > 0)
            {
                return new CdcSnapshotCapture(null, null, null, CdcSnapshotCaptureError.RestrictedScope);
            }
        }

        var sid = admin.GetUserSid();
        if (sid is null || string.IsNullOrWhiteSpace(sid.Value.Value) || sid.Value.Value.Length > 256)
        {
            return new CdcSnapshotCapture(null, null, null, CdcSnapshotCaptureError.MissingSid);
        }

        // A creator whose groups are unknown (Degraded or unmarked) would snapshot an empty set that delivery later treats as complete.
        if (Autheris.Domain.Identity.GroupResolutionClaims.Read(admin) != Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        {
            return new CdcSnapshotCapture(null, null, null, CdcSnapshotCaptureError.GroupsUnresolved);
        }

        var groups = admin.GetGroupSids().Select(g => g.Value).Distinct(StringComparer.Ordinal).ToList();
        if (groups.Count > options.MaxSnapshotGroups)
        {
            return new CdcSnapshotCapture(null, null, null, CdcSnapshotCaptureError.TooLarge);
        }

        var roles = admin.GetUserRoles().Distinct(StringComparer.Ordinal).ToList();
        if (roles.Count > 256 || roles.Any(static r => r.Length > 256))
        {
            return new CdcSnapshotCapture(null, null, null, CdcSnapshotCaptureError.TooLarge);
        }

        return new CdcSnapshotCapture(sid.Value.Value, groups, roles, CdcSnapshotCaptureError.None);
    }

    /// <summary>Returns <c>null</c> (deny) when the snapshot is missing, incomplete or older than <see cref="CdcWebhooksOptions.CreatorSnapshotMaxAgeDays"/>.</summary>
    public static ClaimsPrincipal? TryBuild(CloudEventWebhookSubscription subscription, TimeProvider time, CdcWebhooksOptions options)
    {
        Evaluate(subscription, time, options, out var principal);
        return principal;
    }

    /// <summary>Like <see cref="TryBuild"/>, but tells an expired snapshot from a missing one.</summary>
    public static CdcSnapshotDenial Evaluate(CloudEventWebhookSubscription subscription, TimeProvider time, CdcWebhooksOptions options, out ClaimsPrincipal? principal)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(options);
        principal = null;

        if (string.IsNullOrWhiteSpace(subscription.CreatedBySid)
            || string.IsNullOrWhiteSpace(subscription.TenantId)
            || subscription.CreatedByGroupSids is null
            || subscription.CreatedByRoles is null
            || subscription.CreatedAt is null)
        {
            return CdcSnapshotDenial.Missing;
        }

        if (options.CreatorSnapshotMaxAgeDays > 0
            && time.GetUtcNow() - subscription.CreatedAt.Value > TimeSpan.FromDays(options.CreatorSnapshotMaxAgeDays))
        {
            return CdcSnapshotDenial.Expired;
        }

        principal = BuildPrincipal(subscription, subscription.CreatedByGroupSids, time, options);
        return CdcSnapshotDenial.None;
    }

    /// <summary>Builds the delivery-time <see cref="ClaimsPrincipal"/> using the supplied (live or snapshot) group SIDs and snapshot roles.</summary>
    public static ClaimsPrincipal BuildPrincipal(
        CloudEventWebhookSubscription subscription,
        IReadOnlyCollection<string> groupSids,
        TimeProvider time,
        CdcWebhooksOptions options)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        return BuildPrincipal(subscription, groupSids, subscription.CreatedByRoles ?? [], time, options);
    }

    /// <summary>Builds the delivery-time <see cref="ClaimsPrincipal"/> using the supplied live group SIDs and live roles.</summary>
    public static ClaimsPrincipal BuildPrincipal(
        CloudEventWebhookSubscription subscription,
        IReadOnlyCollection<string> groupSids,
        IReadOnlyCollection<string> roles,
        TimeProvider time,
        CdcWebhooksOptions options)
    {
        ArgumentNullException.ThrowIfNull(subscription);
        ArgumentNullException.ThrowIfNull(groupSids);
        ArgumentNullException.ThrowIfNull(roles);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(options);

        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, subscription.CreatedBySid!),
            new(TenantClaimType, subscription.TenantId)
        };
        claims.AddRange(groupSids.Where(g => !string.IsNullOrWhiteSpace(g)).Select(Autheris.Domain.Common.IdentityClaimIssuers.CreateGroupSidClaim));
        claims.AddRange(roles.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => new Claim(ClaimTypes.Role, r)));

        // The snapshot is a stored pipeline result: marked as such, valid until the snapshot age limit.
        claims.Add(Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker());
        claims.Add(Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete));
        // Without an age limit the principal is still rebuilt per delivery, so its groups are valid for that delivery window only.
        claims.Add(Autheris.Domain.Identity.GroupResolutionClaims.CreateExpiresAt(options.CreatorSnapshotMaxAgeDays > 0 && subscription.CreatedAt.HasValue
            ? subscription.CreatedAt.Value.AddDays(options.CreatorSnapshotMaxAgeDays)
            : time.GetUtcNow().AddMinutes(5)));

        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthenticationType));
    }
}
