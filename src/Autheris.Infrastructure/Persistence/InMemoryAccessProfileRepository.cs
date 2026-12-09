namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

public sealed class InMemoryAccessProfileRepository : IAccessProfileRepository
{
    private readonly ConcurrentDictionary<(TenantId Tenant, string ProfileId), AccessProfile> _profiles = new();
    private readonly object _decisionGate = new();
    private readonly Action<AuditLogEntry>? _decisionAuditSink;
    private readonly TimeProvider _time;
    private readonly IIndividualGrantLimits _grantLimits;

    /// <param name="decisionAuditSink">Test/dev hook called inside the decision gate before the status changes; a failure aborts the decision.</param>
    /// <param name="timeProvider">Clock for the assignment timestamps; defaults to the system clock.</param>
    /// <param name="individualGrantLimits">The host's individual grant limits (read-time expiry clamp); unbounded when null.</param>
    public InMemoryAccessProfileRepository(
        Action<AuditLogEntry>? decisionAuditSink = null, TimeProvider? timeProvider = null, IIndividualGrantLimits? individualGrantLimits = null)
    {
        _decisionAuditSink = decisionAuditSink;
        _time = timeProvider ?? TimeProvider.System;
        _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;
    }

    public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(TenantId tenantId, string subject, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);

        var now = _time.GetUtcNow();
        var list = _profiles.Values
            .Where(p => p.TenantId == tenantId &&
                        p.IsActive(now, _grantLimits) &&
                        p.Assignments.Any(a => a.SubjectType == AccessProfileSubjectType.User &&
                                               string.Equals(a.Subject, subject, StringComparison.OrdinalIgnoreCase) &&
                                               AccessProfileAssignmentRules.IsEffective(p, a, now, _grantLimits)))
            .ToList();

        return Task.FromResult<IReadOnlyList<AccessProfile>>(list);
    }

    public Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(TenantId tenantId, CancellationToken ct = default)
    {
        var list = _profiles.Values
            .Where(p => p.TenantId == tenantId)
            .OrderBy(p => p.Name)
            .ToList();

        return Task.FromResult<IReadOnlyList<AccessProfile>>(list);
    }

    public Task<AccessProfile?> GetProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileId);

        _profiles.TryGetValue((tenantId, profileId), out var profile);
        return Task.FromResult(profile);
    }

    public Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(profile.ProfileId);

        lock (_decisionGate)
        {
            _profiles.TryGetValue((profile.TenantId, profile.ProfileId), out var current);
            var assignments = profile.Assignments.Select(a =>
            {
                // The id and the decision state are server-owned: a live row keeps its id, a rejected row is replaced by a new pending one.
                var prior = current?.Assignments.FirstOrDefault(e => e.SubjectType == a.SubjectType && string.Equals(e.Subject.Trim(), a.Subject.Trim(), StringComparison.OrdinalIgnoreCase));
                if (prior?.Status == AccessProfileAssignmentStatus.Rejected)
                {
                    prior = null;
                }

                return a with
                {
                    Id = prior?.Id ?? Guid.NewGuid(),
                    Status = AccessProfileAssignmentRules.NeedsApproval(profile) && a.ApprovedBy is null
                        ? AccessProfileAssignmentStatus.Pending
                        : AccessProfileAssignmentStatus.Approved,
                    RejectedBy = null, RejectedAt = null, RejectReason = null
                };
            }).ToList();
            profile.Assignments.Clear();
            profile.Assignments.AddRange(assignments);
            _profiles[(profile.TenantId, profile.ProfileId)] = profile;
        }

        return Task.CompletedTask;
    }

    public Task<bool> DeleteProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileId);

        var removed = _profiles.TryRemove((tenantId, profileId), out _);
        return Task.FromResult(removed);
    }

    // the typed assignment API of the in-memory test double. It applies the same rules as the persisted stores for the explicit
    // API; the Production registers the persisted repositories.

    public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
        TenantId tenantId, IReadOnlyCollection<string> users, IReadOnlyCollection<string> groups, IReadOnlyCollection<string> roles, CancellationToken ct = default)
    {
        var now = _time.GetUtcNow();
        var wanted = new HashSet<(AccessProfileSubjectType, string)>();
        foreach (var u in users ?? []) wanted.Add((AccessProfileSubjectType.User, u.Trim().ToUpperInvariant()));
        foreach (var g in groups ?? []) wanted.Add((AccessProfileSubjectType.Group, g.Trim().ToUpperInvariant()));
        foreach (var r in roles ?? []) wanted.Add((AccessProfileSubjectType.Role, r.Trim().ToUpperInvariant()));

        var matches = _profiles.Values
            .Where(p => p.TenantId == tenantId &&
                        p.Assignments.Any(a => wanted.Contains((a.SubjectType, a.Subject.Trim().ToUpperInvariant())) && AccessProfileAssignmentRules.IsEffective(p, a, now, _grantLimits)))
            .ToList();
        return Task.FromResult(AccessProfileAssignmentRules.Order(matches));
    }

    public Task<AccessProfileAssignment> AssignProfileAsync(TenantId tenantId, string profileId, AccessProfileAssignment assignment, CancellationToken ct = default)
    {
        var profile = RequireProfile(tenantId, profileId);
        var now = _time.GetUtcNow();
        lock (_decisionGate)
        {
            var subject = assignment.Subject.Trim();
            var existing = profile.Assignments.FirstOrDefault(a => a.SubjectType == assignment.SubjectType && string.Equals(a.Subject, subject, StringComparison.OrdinalIgnoreCase));
            if (existing?.Status == AccessProfileAssignmentStatus.Rejected)
            {
                existing = null; // a rejected row is history: assigning again starts a new pending assignment
            }

            var stored = assignment with
            {
                AssignedAt = now, Subject = subject, ApprovedAt = assignment.ApprovedBy is null ? null : assignment.ApprovedAt ?? now,
                Id = existing?.Id ?? Guid.NewGuid(),
                Status = AccessProfileAssignmentRules.NeedsApproval(profile) && assignment.ApprovedBy is null
                    ? AccessProfileAssignmentStatus.Pending
                    : AccessProfileAssignmentStatus.Approved,
                RejectedBy = null, RejectedAt = null, RejectReason = null
            };
            AccessProfileAssignmentRules.ValidateForAssignment(profile, stored, now, _grantLimits);
            Replace(profile, stored);
            return Task.FromResult(stored);
        }
    }

    public Task<AccessProfileAssignment> DecideAssignmentAsync(TenantId tenantId, string profileId, Guid assignmentId, bool approve, string actor, string? reason, AuditLogEntry decisionAudit, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        ArgumentNullException.ThrowIfNull(decisionAudit);
        lock (_decisionGate)
        {
            var profile = RequireProfile(tenantId, profileId);
            var existing = profile.Assignments.FirstOrDefault(a => a.Id == assignmentId) ?? throw new KeyNotFoundException("The assignment does not exist.");
            if (!AccessProfileAssignmentRules.NeedsApproval(profile) || existing.Status != AccessProfileAssignmentStatus.Pending)
            {
                throw new AccessProfileAssignmentRejectedException(AccessProfileAssignmentRules.NotPending, "The assignment is not waiting for a decision.");
            }

            var now = _time.GetUtcNow();
            var trimmedActor = actor.Trim();
            AccessProfileAssignment decided;
            if (approve)
            {
                AccessProfileAssignmentRules.ValidateApprover(profile, existing, trimmedActor);
                decided = existing with { Status = AccessProfileAssignmentStatus.Approved, ApprovedBy = trimmedActor, ApprovedAt = now };
            }
            else
            {
                var text = string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();
                decided = existing with { Status = AccessProfileAssignmentStatus.Rejected, RejectedBy = trimmedActor, RejectedAt = now, RejectReason = text };
            }

            try
            {
                _decisionAuditSink?.Invoke(decisionAudit);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw new Autheris.Application.Audit.AuditUnavailableException("The decision audit could not be written.", ex);
            }

            Replace(profile, decided);
            return Task.FromResult(decided);
        }
    }

    public Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(TenantId tenantId, int max, PendingAssignmentKey? after = null, CancellationToken ct = default)
    {
        var cap = Math.Clamp(max, 1, 500);
        List<PendingAccessProfileAssignment> all;
        lock (_decisionGate)
        {
            all = _profiles.Values
                .Where(p => p.TenantId == tenantId && AccessProfileAssignmentRules.NeedsApproval(p))
                .SelectMany(p => p.Assignments.Where(a => a.Status == AccessProfileAssignmentStatus.Pending).Select(a => new PendingAccessProfileAssignment(p, a)))
                .Where(x => after is not { } k || x.Assignment.AssignedAt < k.AssignedAt || (x.Assignment.AssignedAt == k.AssignedAt && x.Assignment.Id.CompareTo(k.AssignmentId) > 0))
                .OrderByDescending(x => x.Assignment.AssignedAt)
                .ThenBy(x => x.Assignment.Id)
                .Take(cap + 1)
                .ToList();
        }

        var hasMore = all.Count > cap;
        return Task.FromResult(new PendingAccessProfileAssignmentPage(hasMore ? all.Take(cap).ToList() : all, hasMore));
    }

    public Task<AccessProfileAssignment> RenewAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, DateTimeOffset newExpiresAt, string approvedBy, CancellationToken ct = default)
    {
        var profile = RequireProfile(tenantId, profileId);
        var existing = RequireAssignment(profile, subjectType, subject);
        if (existing.Status == AccessProfileAssignmentStatus.Rejected)
        {
            throw new AccessProfileAssignmentRejectedException(AccessProfileAssignmentRules.NotPending, "A rejected assignment cannot be renewed; assign it again.");
        }

        AccessProfileAssignmentRules.ValidateApprover(profile, existing, approvedBy);
        var now = _time.GetUtcNow();
        var renewed = existing with
        {
            AssignedAt = now, ExpiresAt = newExpiresAt, ApprovedBy = approvedBy.Trim(), ApprovedAt = now, RenewalCount = existing.RenewalCount + 1,
            Status = AccessProfileAssignmentStatus.Approved
        };
        AccessProfileAssignmentRules.ValidateForAssignment(profile, renewed, now, _grantLimits);
        Replace(profile, renewed);
        return Task.FromResult(renewed);
    }


    public Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DeactivatedProfileAssignment>>([]);

    public Task<IReadOnlyList<RevokedRowFilterConsent>> GetRevokedRowFilterConsentsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<RevokedRowFilterConsent>>([]);

    public Task<bool> RemoveAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default)
    {
        var profile = RequireProfile(tenantId, profileId);
        var removed = profile.Assignments.RemoveAll(a => a.SubjectType == subjectType && string.Equals(a.Subject, subject.Trim(), StringComparison.OrdinalIgnoreCase)) > 0;
        return Task.FromResult(removed);
    }

    private AccessProfile RequireProfile(TenantId tenantId, string profileId) =>
        _profiles.TryGetValue((tenantId, profileId), out var p) ? p : throw new KeyNotFoundException($"Access profile '{profileId}' does not exist.");

    private static AccessProfileAssignment RequireAssignment(AccessProfile profile, AccessProfileSubjectType type, string subject) =>
        profile.Assignments.FirstOrDefault(a => a.SubjectType == type && string.Equals(a.Subject, subject.Trim(), StringComparison.OrdinalIgnoreCase))
        ?? throw new KeyNotFoundException($"Assignment of '{subject}' does not exist.");

    private static void Replace(AccessProfile profile, AccessProfileAssignment assignment)
    {
        profile.Assignments.RemoveAll(a => a.SubjectType == assignment.SubjectType && string.Equals(a.Subject, assignment.Subject, StringComparison.OrdinalIgnoreCase));
        profile.Assignments.Add(assignment);
    }
}
