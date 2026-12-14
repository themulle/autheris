namespace Autheris.Tests.Unit.Api.ApprovalInbox;

using Autheris.Api.Endpoints.Approvals;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using static Autheris.Tests.Unit.Api.ApprovalInbox.ProfileAssignmentInboxSourceTests;
using Xunit;

/// <summary>
/// Issue #1779: the decision route of an access-profile assignment requires the GovernanceAdmin policy, so the inbox lists the pending
/// assignments only to callers who pass it; anyone else learns no profile or assignment id and causes no store or catalog read.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProfileAssignmentInboxPolicyGateTests
{
    [Theory]
    [InlineData("Consumer")]
    [InlineData("TenantAdmin")]
    [InlineData("SecurityAuditor")]
    public async Task PlainCaller_SeesNothing_AndReadsNoStore(string role)
    {
        // The decision route requires the GovernanceAdmin policy; a caller who cannot decide learns no profile or assignment id and causes no store read.
        var repo = new CountingRepository(await SeedAsync("p1", ["sales.public.orders"], Pending(Guid.NewGuid(), "grp"), Pending(Guid.NewGuid(), Grantee, AccessProfileSubjectType.User)));

        var result = await new ProfileAssignmentInboxSource().ListAsync(BuildAs(role, repo), 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        result.Truncated.ShouldBeFalse();
        repo.PendingReads.ShouldBe(0);
    }

    [Fact]
    public async Task PlainCaller_TriggersNoCatalogRead_ForUnmaskedIndividual()
    {
        var repo = await SeedAsync("p1", ["sales.public.orders"], Pending(Guid.NewGuid(), Grantee, AccessProfileSubjectType.User));
        var owners = new OwnerStub(true);

        var result = await new ProfileAssignmentInboxSource().ListAsync(BuildAs("Consumer", repo, owners), 500, CancellationToken.None);

        result.Items.ShouldBeEmpty();
        owners.Asked.ShouldBe(0);
    }

    [Fact]
    public async Task GovernanceAdmin_StillSeesDecidableItems()
    {
        var repo = new CountingRepository(await SeedAsync("p1", ["sales.public.orders"], Pending(Guid.NewGuid(), "grp")));

        var result = await new ProfileAssignmentInboxSource().ListAsync(BuildAs("GovernanceAdmin", repo), 500, CancellationToken.None);

        result.Items.Count.ShouldBe(1);
        repo.PendingReads.ShouldBe(1);
    }

    /// <summary>Counts pending-assignment page reads; every other member is unused by the inbox source.</summary>
    private sealed class CountingRepository(InMemoryAccessProfileRepository inner) : IAccessProfileRepository
    {
        public int PendingReads { get; private set; }

        public Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(int max, PendingAssignmentKey? after, CancellationToken ct = default)
        {
            PendingReads++;
            return inner.ListPendingAssignmentsAsync(max, after, ct);
        }

        public Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(CancellationToken ct = default) => inner.GetAllProfilesAsync(ct);

        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(string subject, CancellationToken ct = default) => inner.GetProfilesForSubjectAsync(subject, ct);

        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
IReadOnlyCollection<string> users, IReadOnlyCollection<string> groups, IReadOnlyCollection<string> roles, CancellationToken ct = default) =>
            inner.GetProfilesForSubjectsAsync(users, groups, roles, ct);

        public Task<AccessProfile?> GetProfileAsync(string profileId, CancellationToken ct = default) => inner.GetProfileAsync(profileId, ct);

        public Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default) => inner.UpsertProfileAsync(profile, ct);

        public Task<bool> DeleteProfileAsync(string profileId, CancellationToken ct = default) => inner.DeleteProfileAsync(profileId, ct);

        public Task<AccessProfileAssignment> AssignProfileAsync(string profileId, AccessProfileAssignment assignment, CancellationToken ct = default) =>
            inner.AssignProfileAsync(profileId, assignment, ct);

        public Task<AccessProfileAssignment> DecideAssignmentAsync(
string profileId, Guid assignmentId, bool approve, string actor, string? reason, AuditLogEntry decisionAudit, CancellationToken ct = default) =>
            inner.DecideAssignmentAsync(profileId, assignmentId, approve, actor, reason, decisionAudit, ct);

        public Task<AccessProfileAssignment> RenewAssignmentAsync(
string profileId, AccessProfileSubjectType subjectType, string subject, DateTimeOffset newExpiresAt, string approvedBy, CancellationToken ct = default) =>
            inner.RenewAssignmentAsync(profileId, subjectType, subject, newExpiresAt, approvedBy, ct);

        public Task<bool> RemoveAssignmentAsync(string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default) =>
            inner.RemoveAssignmentAsync(profileId, subjectType, subject, ct);

        public Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default) => inner.GetDeactivatedAssignmentsAsync(ct);
    }
}
