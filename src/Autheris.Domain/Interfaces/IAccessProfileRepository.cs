namespace Autheris.Domain.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public interface IAccessProfileRepository
{
    Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(TenantId tenantId, string subject, CancellationToken ct = default);
    Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(TenantId tenantId, CancellationToken ct = default);
    Task<AccessProfile?> GetProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default);
    Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default);
    Task<bool> DeleteProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default);

    /// <summary>
    /// the profiles that are EFFECTIVE for a caller, found through its user ids (SIDs, aliases), its groups and its roles. Expired,
    /// unapproved <c>Unmasked</c> and over-limit assignments are not returned. The result is ordered most restrictive first (Strict, Default,
    /// Unmasked; ties by profile id), so taking the first matching profile is deterministic. A store failure throws; it never returns an empty list.
    /// </summary>
    Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
        TenantId tenantId,
        IReadOnlyCollection<string> users,
        IReadOnlyCollection<string> groups,
        IReadOnlyCollection<string> roles,
        CancellationToken ct = default);

    /// <summary>
    /// adds or replaces ONE assignment (the grant period starts now). Individual users need an explicit expiry, an individual<c>Unmasked</c>
    /// grant needs one approver other than its requester and grantee and at most 30 days, a break-glass exception at most 72 hours; otherwise
    /// <see cref="AccessProfileAssignmentRejectedException"/> is thrown and nothing is stored.
    /// </summary>
    Task<AccessProfileAssignment> AssignProfileAsync(TenantId tenantId, string profileId, AccessProfileAssignment assignment, CancellationToken ct = default);

    /// <summary>
    /// decides a PENDING assignment of an <c>Unmasked</c> profile by its id: approve (the approver rules apply) or reject. The first decision wins; any other state throws
    /// <see cref="AccessProfileAssignmentRejectedException"/> with <see cref="AccessProfileAssignmentRules.NotPending"/>. An unknown or foreign-tenant id throws <see cref="KeyNotFoundException"/>.
    /// <paramref name="decisionAudit"/> is written atomically with the status change: when the write fails, an <c>AuditUnavailableException</c> is thrown and nothing changes. A lost race writes no audit.
    /// </summary>
    Task<AccessProfileAssignment> DecideAssignmentAsync(TenantId tenantId, string profileId, Guid assignmentId, bool approve, string actor, string? reason, AuditLogEntry decisionAudit, CancellationToken ct = default);

    /// <summary>
    /// the pending assignments that need an approver (at most <paramref name="max"/>, newest first, then by id). With <paramref name="after"/> the page holds the rows strictly after that
    /// position of the same order. A store failure throws; there is no partial page.
    /// </summary>
    Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(TenantId tenantId, int max, PendingAssignmentKey? after = null, CancellationToken ct = default);

    /// <summary>renews an assignment with a new approval (never by the grantee), restarts its grant period and increments its renewal count. Break-glass is not renewable.</summary>
    Task<AccessProfileAssignment> RenewAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, DateTimeOffset newExpiresAt, string approvedBy, CancellationToken ct = default);

    /// <summary>removes one assignment; false when it did not exist.</summary>
    Task<bool> RemoveAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default);

    /// <summary>Profile assignments that the authorization migration deactivated, across tenants (report only).</summary>
    Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default);

    /// <summary>Consents revoked by row-policy migration due to unconvertible row filters (report only).</summary>
    Task<IReadOnlyList<RevokedRowFilterConsent>> GetRevokedRowFilterConsentsAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<RevokedRowFilterConsent>>([]);
}

/// <summary>An access-profile assignment that the authorization migration deactivated.</summary>
public sealed record DeactivatedProfileAssignment(string TenantId, string ProfileId, string Subject, string SubjectType, string Reason);

/// <summary>A consent revoked because its legacy row filter could not be converted to a row policy.</summary>
public sealed record RevokedRowFilterConsent(string ConsentId, string TenantId, string TableId, string RevokeReason);
