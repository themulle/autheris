namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;

/// <summary>
/// Access profiles and assignments in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="IAccessProfileRepository"/>.
/// </summary>
public sealed class GovernanceAccessProfileRepository(IGovernanceDbSession session) : IAccessProfileRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));
    private readonly GovernanceAuthzMigrationReportStore _migrationReports = new(session);
    private AccessProfileStore? _accessProfileStore;

    private AccessProfileStore AccessProfiles => _accessProfileStore ??= new AccessProfileStore(
        _session.Dialect,
        async (_, ct) =>
        {
            var connection = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
            return new AccessProfileStoreScope(connection, connection.DisposeAsync);
        },
        writeInvalidator: _session.WriteInvalidator,
        auditInTransaction: _session.EnlistAuditEventAsync,
        transactionCommitted: _session.NotifyTransactionCommitted,
        rollbackTransaction: _session.RollbackTransactionAsync,
        grantLimits: _session.GrantLimits,
        flushAuditBeforeCommit: _session.FlushDeferredAuditAsync);

    public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(string subject, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subject);
        return AccessProfiles.GetProfilesForSubjectsAsync([subject], [], [], ct);
    }

    public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
        IReadOnlyCollection<string> users,
        IReadOnlyCollection<string> groups,
        IReadOnlyCollection<string> roles,
        CancellationToken ct = default) =>
        AccessProfiles.GetProfilesForSubjectsAsync(users, groups, roles, ct);

    public Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(CancellationToken ct = default) =>
        AccessProfiles.GetAllProfilesAsync(ct);

    public Task<AccessProfile?> GetProfileAsync(string profileId, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileId);
        return AccessProfiles.GetProfileAsync(profileId, ct);
    }

    public Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default) =>
        AccessProfiles.UpsertProfileAsync(profile, ct);

    public Task<bool> DeleteProfileAsync(string profileId, CancellationToken ct = default) =>
        AccessProfiles.DeleteProfileAsync(profileId, ct);

    public Task<AccessProfileAssignment> AssignProfileAsync(string profileId, AccessProfileAssignment assignment, CancellationToken ct = default) =>
        AccessProfiles.AssignProfileAsync(profileId, assignment, ct);

    public Task<AccessProfileAssignment> DecideAssignmentAsync(
        string profileId,
        Guid assignmentId,
        bool approve,
        string actor,
        string? reason,
        AuditLogEntry decisionAudit,
        CancellationToken ct = default) =>
        AccessProfiles.DecideAssignmentAsync(profileId, assignmentId, approve, actor, reason, decisionAudit, ct);

    public Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(int max, PendingAssignmentKey? after = null, CancellationToken ct = default) =>
        AccessProfiles.ListPendingAssignmentsAsync(max, after, ct);

    public Task<AccessProfileAssignment> RenewAssignmentAsync(
        string profileId,
        AccessProfileSubjectType subjectType,
        string subject,
        DateTimeOffset newExpiresAt,
        string approvedBy,
        CancellationToken ct = default) =>
        AccessProfiles.RenewAssignmentAsync(profileId, subjectType, subject, newExpiresAt, approvedBy, ct);

    public Task<bool> RemoveAssignmentAsync(string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default) =>
        AccessProfiles.RemoveAssignmentAsync(profileId, subjectType, subject, ct);

    public Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default) =>
        _migrationReports.GetDeactivatedAssignmentsAsync(ct);

    public Task<IReadOnlyList<RevokedRowFilterConsent>> GetRevokedRowFilterConsentsAsync(CancellationToken ct = default) =>
        _migrationReports.GetRevokedRowFilterConsentsAsync(ct);
}
