namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Linq;

/// <summary>who a profile is assigned to. Standing access is given to groups and roles; individual users are time-bound.</summary>
public enum AccessProfileSubjectType
{
    User = 0,
    Group = 1,
    Role = 2
}

/// <summary>assignment kind for access profiles.</summary>
public enum AccessProfileAssignmentKind
{
    Standard = 0
}

/// <summary>The decision state of an assignment: waiting for an approver, approved, or refused by an approver (a refused assignment never grants anything).</summary>
public enum AccessProfileAssignmentStatus
{
    Pending = 0,
    Approved = 1,
    Rejected = 2
}

/// <summary>
/// One row of <c>ACCESS_PROFILE_ASSIGNMENTS</c>. <see cref="AssignedAt"/> is the start of the current grant period (set by the repository, a
/// renewal restarts it). <see cref="CreatedBy"/> is the requester, <see cref="ApprovedBy"/> the one approver (a single decision, issue #1132).
/// </summary>
public sealed record AccessProfileAssignment
{
    /// <summary>Server-generated identity of the assignment (stable across renewal); never taken from a client.</summary>
    public Guid Id { get; init; }
    public AccessProfileAssignmentStatus Status { get; init; } = AccessProfileAssignmentStatus.Pending;
    public string? RejectedBy { get; init; }
    public DateTimeOffset? RejectedAt { get; init; }
    public string? RejectReason { get; init; }
    public required string Subject { get; init; }
    public AccessProfileSubjectType SubjectType { get; init; } = AccessProfileSubjectType.User;
    public DateTimeOffset AssignedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExpiresAt { get; init; }
    public string? CreatedBy { get; init; }
    public string? ApprovedBy { get; init; }
    public DateTimeOffset? ApprovedAt { get; init; }
    public string? Justification { get; init; }
    public AccessProfileAssignmentKind Kind { get; init; } = AccessProfileAssignmentKind.Standard;

    /// <summary>number of approved renewals of this assignment.</summary>
    public int RenewalCount { get; init; }
}

/// <summary>A write was refused because it violates the individual-grant or <c>Unmasked</c> rules. <see cref="Code"/> is a stable machine-readable reason.</summary>
public sealed class AccessProfileAssignmentRejectedException(string code, string message) : InvalidOperationException(message)
{
    public string Code { get; } = code;
}

/// <summary>An approval was committed but the cache invalidation after it failed; <see cref="Decided"/> is the committed row (the decision stands, the caller must fail closed).</summary>
public sealed class AccessProfileInvalidationFailedException(AccessProfileAssignment decided, Exception inner)
    : InvalidOperationException("The decision was stored but the access profile cache could not be invalidated.", inner)
{
    public AccessProfileAssignment Decided { get; } = decided;
}

/// <summary>
/// write-time validation, read-time effectiveness (fail closed) and deterministic precedence of profile assignments.
/// <c>Unmasked</c> takes effect only through (a) a group/role mapping approved by an administrator other than its requester or (b) a time-bound
/// individual grant (bounded only by the operator-configured limits, requester, approver and grantee all different). Both are a single approval
/// with separation of duties, not a four-eyes review (issue #1132, owner decision on #1121: unmasking non-<c>secret</c> data is a single approval;
/// an <c>Unmasked</c> profile is enforced as <c>Default</c> on <c>secret</c> tables, whose grants need the engine's two approvals).
/// </summary>
public static class AccessProfileAssignmentRules
{
    /// <summary>Recertification cadence of a standing <c>Unmasked</c> group/role mapping (C1 route (a), owner Q5): the approval lapses after this period.</summary>
    public static readonly TimeSpan UnmaskedMappingRecertification = TimeSpan.FromDays(90);

    public const string RequiresExpiry = "INDIVIDUAL_GRANT_REQUIRES_EXPIRY";
    public const string ExpiryInThePast = "GRANT_EXPIRY_IN_THE_PAST";
    public const string TooLong = "GRANT_EXCEEDS_MAXIMUM_DURATION";
    /// <summary>An individual <c>Unmasked</c> grant lacks its approval: a requester, a justification and one approver other than the requester and the grantee.</summary>
    public const string ApprovalRequired = "UNMASKED_REQUIRES_APPROVAL";
    public const string SameApprover = "APPROVER_MUST_DIFFER";
    public const string SelfRenewal = "RENEWAL_BY_GRANTEE_FORBIDDEN";
    public const string KindConflict = "ASSIGNMENT_KIND_CONFLICT";
    public const string RoleSubjectUnsupported = "ROLE_ASSIGNEE_UNSUPPORTED";
    /// <summary>The assignment is not waiting for a decision (already decided, or its profile needs no approval).</summary>
    public const string NotPending = "ASSIGNMENT_NOT_PENDING";

    /// <summary>Only an <c>Unmasked</c> profile needs an approver; every other mode can only tighten access.</summary>
    public static bool NeedsApproval(AccessProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return profile.MaskingMode == MaskingPolicyMode.Unmasked;
    }

    private static bool Same(string? a, string? b) => a != null && b != null && string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>The operator-configured maximum duration of an assignment of this kind to this subject type; null for a standing group/role mapping or when no limit is configured (there are no compiled-in ceilings).</summary>
    public static TimeSpan? MaxDuration(AccessProfile profile, AccessProfileAssignment a, IIndividualGrantLimits limits)
    {
        if (a.SubjectType != AccessProfileSubjectType.User)
        {
            return null;
        }

        return profile.MaskingMode == MaskingPolicyMode.Unmasked ? limits.UnmaskedMax : limits.RegularMax;
    }

    /// <summary>
    /// The expiry that applies when the assignment is read: the earlier of the stored expiry and <c>AssignedAt + maximum</c> (a legacy assignment without
    /// expiry is clamped, never permanent). Null only for a standing group/role mapping without expiry.
    /// </summary>
    public static DateTimeOffset? EffectiveExpiry(AccessProfile profile, AccessProfileAssignment a, IIndividualGrantLimits limits)
    {
        var limit = MaxDuration(profile, a, limits) is { } max ? GrantTimeMath.AddSaturating(a.AssignedAt, max) : (DateTimeOffset?)null;
        if (a.ExpiresAt is not { } explicitExpiry)
        {
            return limit;
        }

        return limit is { } l && l < explicitExpiry ? l : explicitExpiry;
    }

    /// <summary>
    /// The instant from which <paramref name="a"/> no longer grants <paramref name="profile"/>, null when it never lapses by time (a standing group/role mapping of a
    /// non-<c>Unmasked</c> profile without expiry). It is the earlier of the clamped expiry and, for a standing <c>Unmasked</c> mapping,
    /// <c>ApprovedAt + 90 days</c> (recertification; no approval time means already lapsed).
    /// </summary>
    public static DateTimeOffset? EffectiveUntil(AccessProfile profile, AccessProfileAssignment a, IIndividualGrantLimits limits)
    {
        var until = EffectiveExpiry(profile, a, limits);

        DateTimeOffset? Earlier(DateTimeOffset? current, DateTimeOffset bound) => current is { } c && c < bound ? c : bound;

        if (profile.MaskingMode == MaskingPolicyMode.Unmasked && a.SubjectType != AccessProfileSubjectType.User)
        {
            return Earlier(until, a.ApprovedAt is { } at ? GrantTimeMath.AddSaturating(at, UnmaskedMappingRecertification) : DateTimeOffset.MinValue);
        }

        return until;
    }

    /// <summary>Throws <see cref="AccessProfileAssignmentRejectedException"/> when <paramref name="a"/> may not be stored for <paramref name="profile"/>.</summary>
    public static void ValidateForAssignment(AccessProfile profile, AccessProfileAssignment a, DateTimeOffset now, IIndividualGrantLimits limits)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(a);
        if (string.IsNullOrWhiteSpace(a.Subject))
        {
            throw new ArgumentException("The assignment subject must not be empty.", nameof(a));
        }

        if (!Enum.IsDefined(a.Kind))
        {
            throw new AccessProfileAssignmentRejectedException(KindConflict, "The assignment kind is not supported.");
        }

        if (a.SubjectType == AccessProfileSubjectType.Role)
        {
            throw new AccessProfileAssignmentRejectedException(RoleSubjectUnsupported, "Role assignees are not supported; assign the profile to a group or a user.");
        }

        var individual = a.SubjectType == AccessProfileSubjectType.User;
        if (a.ExpiresAt is { } expires && expires <= now)
        {
            throw new AccessProfileAssignmentRejectedException(ExpiryInThePast, "The assignment expiry is not in the future.");
        }

        if (individual && a.ExpiresAt is null)
        {
            throw new AccessProfileAssignmentRejectedException(RequiresExpiry, "An individual grant requires an expiry.");
        }

        if (MaxDuration(profile, a, limits) is { } max && a.ExpiresAt is { } e && e > GrantTimeMath.AddSaturating(now, max))
        {
            throw new AccessProfileAssignmentRejectedException(TooLong, $"The assignment exceeds the configured maximum duration of {max.TotalDays:0.#} days.");
        }

        var unmasked = profile.MaskingMode == MaskingPolicyMode.Unmasked;
        if (unmasked && individual && !HasSeparateApproval(a))
        {
            throw new AccessProfileAssignmentRejectedException(ApprovalRequired, "An individual Unmasked grant needs a requester, a justification and an approver other than the requester and the grantee.");
        }
    }

    /// <summary>Separation of duties of the single approval: requester, approver and grantee are three different people.</summary>
    private static bool HasSeparateApproval(AccessProfileAssignment a) =>
        !string.IsNullOrWhiteSpace(a.CreatedBy) && !string.IsNullOrWhiteSpace(a.ApprovedBy) && !string.IsNullOrWhiteSpace(a.Justification) &&
        !Same(a.ApprovedBy, a.CreatedBy) && !Same(a.ApprovedBy, a.Subject) && !Same(a.CreatedBy, a.Subject);

    /// <summary>Validates an approval or renewal by <paramref name="approver"/> of an existing assignment (the grantee never approves; for <c>Unmasked</c> the requester does not either).</summary>
    public static void ValidateApprover(AccessProfile profile, AccessProfileAssignment existing, string approver)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(approver);
        if (Same(approver, existing.Subject))
        {
            throw new AccessProfileAssignmentRejectedException(SelfRenewal, "The grantee cannot approve or renew its own assignment.");
        }

        var unmasked = profile.MaskingMode == MaskingPolicyMode.Unmasked;
        if (unmasked && Same(approver, existing.CreatedBy))
        {
            throw new AccessProfileAssignmentRejectedException(SameApprover, "The approver must differ from the requester.");
        }
    }

    /// <summary>Whether <paramref name="a"/> grants <paramref name="profile"/> at <paramref name="now"/>. Anything doubtful is not effective (fail closed).</summary>
    public static bool IsEffective(AccessProfile profile, AccessProfileAssignment a, DateTimeOffset now, IIndividualGrantLimits limits)
    {
        if (a.Status == AccessProfileAssignmentStatus.Rejected)
        {
            return false;
        }

        if (!Enum.IsDefined(a.Kind))
        {
            return false;
        }

        // The profile's own validity is the stored one; the clamp of Unmasked access happens per assignment below (EffectiveExpiry).
        if (profile.ValidTo is { } profileEnd && profileEnd <= now)
        {
            return false;
        }

        if (EffectiveUntil(profile, a, limits) is { } expiry && expiry <= now)
        {
            return false;
        }

        if (profile.MaskingMode != MaskingPolicyMode.Unmasked)
        {
            return true; // Strict and Default can only tighten.
        }

        return a.SubjectType == AccessProfileSubjectType.User
            ? a.ExpiresAt is not null && HasSeparateApproval(a)
            : !string.IsNullOrWhiteSpace(a.CreatedBy) && !string.IsNullOrWhiteSpace(a.ApprovedBy) && !Same(a.ApprovedBy, a.CreatedBy);
    }

    /// <summary>Most restrictive first: Strict, Default, Unmasked; ties by profile id (ordinal) for a deterministic result.</summary>
    public static IReadOnlyList<AccessProfile> Order(IEnumerable<AccessProfile> profiles) =>
        profiles
            .OrderBy(p => Rank(p.MaskingMode))
            .ThenBy(p => p.ProfileId, StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// The mode a profile is enforced with: an undefined value (e.g. a numeric "7" that slipped through a write path) is enforced as
    /// <see cref="MaskingPolicyMode.Strict"/>, never as an unknown mode that the enforcement would pass through unchanged.
    /// </summary>
    public static MaskingPolicyMode EnforcedMode(MaskingPolicyMode mode) => Enum.IsDefined(mode) ? mode : MaskingPolicyMode.Strict;

    /// <summary>Lower is more restrictive. Explicit for the defined values only; an undefined value ranks exactly as Strict (the mode it is enforced with).</summary>
    public static int Rank(MaskingPolicyMode mode) => EnforcedMode(mode) switch
    {
        MaskingPolicyMode.Strict => 0,
        MaskingPolicyMode.Default => 1,
        MaskingPolicyMode.Unmasked => 2,
        _ => 0
    };
}
