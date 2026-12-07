using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.AccessProfiles;

/// <summary>Decision transitions of the in-memory repository: first decision wins, tenant-scoped ids, rejected rows are history.</summary>
[Trait("Category", "Security")]
public sealed class InMemoryAccessProfileDecisionTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private const string Profile = "prof";

    private static async Task<(InMemoryAccessProfileRepository Repo, AccessProfileAssignment Pending)> SeedAsync(MaskingPolicyMode mode = MaskingPolicyMode.Unmasked)
    {
        var repo = new InMemoryAccessProfileRepository();
        await repo.UpsertProfileAsync(new AccessProfile { ProfileId = Profile, Name = "n", TenantId = Tenant, MaskingMode = mode, TargetTables = ["sales.orders"], CreatedBy = "adm1" });
        var pending = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "mapping"
        });
        return (repo, pending);
    }

    [Fact]
    public async Task Decide_Approve_SetsApprovedAndApprover()
    {
        var (repo, pending) = await SeedAsync();
        pending.Id.ShouldNotBe(Guid.Empty);
        pending.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);

        var approved = await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm2", null);

        approved.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        approved.ApprovedBy.ShouldBe("adm2");
        approved.ApprovedAt.ShouldNotBeNull();
        approved.Id.ShouldBe(pending.Id);
    }

    [Fact]
    public async Task Decide_Reject_SetsRejectFields()
    {
        var (repo, pending) = await SeedAsync();

        var rejected = await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", " not needed ");

        rejected.Status.ShouldBe(AccessProfileAssignmentStatus.Rejected);
        rejected.RejectedBy.ShouldBe("adm2");
        rejected.RejectedAt.ShouldNotBeNull();
        rejected.RejectReason.ShouldBe("not needed");
        rejected.ApprovedBy.ShouldBeNull();
    }

    [Fact]
    public async Task Decide_Twice_ThrowsNotPending()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null);

        var again = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm3", null));
        again.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Decide_UnknownId_ThrowsKeyNotFound()
    {
        var (repo, _) = await SeedAsync();

        await Should.ThrowAsync<KeyNotFoundException>(() => repo.DecideAssignmentAsync(Tenant, Profile, Guid.NewGuid(), true, "adm2", null));
    }

    [Fact]
    public async Task Decide_ForeignTenantId_ThrowsKeyNotFound()
    {
        var (repo, pending) = await SeedAsync();

        await Should.ThrowAsync<KeyNotFoundException>(() => repo.DecideAssignmentAsync(new TenantId("tenant-b"), Profile, pending.Id, true, "adm2", null));
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Decide_NonUnmasked_ThrowsNotPending()
    {
        var (repo, assigned) = await SeedAsync(MaskingPolicyMode.Default);
        assigned.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, assigned.Id, false, "adm2", null));
        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Decide_Approve_ByCreatorOrGrantee_IsRefused()
    {
        var (repo, pending) = await SeedAsync();

        (await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm1", null)))
            .Code.ShouldBe(AccessProfileAssignmentRules.SameApprover);
        (await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "grp", null)))
            .Code.ShouldBe(AccessProfileAssignmentRules.SelfRenewal);
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Renew_Rejected_ThrowsNotPending()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null);

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() =>
            repo.RenewAssignmentAsync(Tenant, Profile, AccessProfileSubjectType.Group, "grp", DateTimeOffset.UtcNow.AddDays(10), "adm3"));
        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Assign_OverRejected_NewIdPending_RejectFieldsCleared()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", "no");

        var again = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "GRP", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "again"
        });

        again.Id.ShouldNotBe(pending.Id);
        again.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        again.RejectedBy.ShouldBeNull();
        again.RejectedAt.ShouldBeNull();
        again.RejectReason.ShouldBeNull();
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Assign_OverRejected_IgnoresCallerSuppliedIdAndApprover()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null);
        var forged = Guid.NewGuid();

        var again = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "again",
            Id = forged, Status = AccessProfileAssignmentStatus.Approved
        });

        again.Id.ShouldNotBe(forged);
        again.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        AccessProfileAssignmentRules.IsEffective((await repo.GetProfileAsync(Tenant, Profile))!, again, DateTimeOffset.UtcNow).ShouldBeFalse();
    }

    [Fact]
    public async Task Assign_OverPending_KeepsId()
    {
        var (repo, pending) = await SeedAsync();

        var again = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "update"
        });

        again.Id.ShouldBe(pending.Id);
        again.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task ListPending_ExcludesNonUnmaskedAndDecided()
    {
        var (repo, pending) = await SeedAsync();
        var other = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp2", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "second"
        });
        await repo.DecideAssignmentAsync(Tenant, Profile, other.Id, false, "adm2", null);
        await repo.UpsertProfileAsync(new AccessProfile { ProfileId = "masked", Name = "m", TenantId = Tenant, MaskingMode = MaskingPolicyMode.Default, TargetTables = ["a.b"] });
        await repo.AssignProfileAsync(Tenant, "masked", new AccessProfileAssignment { Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1" });

        var page = await repo.ListPendingAssignmentsAsync(Tenant, 10);

        page.Items.Select(i => i.Assignment.Id).ShouldBe([pending.Id]);
        page.HasMore.ShouldBeFalse();
        (await repo.ListPendingAssignmentsAsync(new TenantId("tenant-b"), 10)).Items.ShouldBeEmpty();
    }

    [Fact]
    public async Task ListPending_CapsAndReportsHasMore()
    {
        var (repo, _) = await SeedAsync();
        for (var i = 0; i < 3; i++)
        {
            await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment { Subject = $"g{i}", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1" });
        }

        var page = await repo.ListPendingAssignmentsAsync(Tenant, 2);

        page.Items.Count.ShouldBe(2);
        page.HasMore.ShouldBeTrue();
    }

    [Fact]
    public async Task Decide_Concurrent_ApproveReject_OneTerminalState()
    {
        var (repo, pending) = await SeedAsync();

        var approve = Task.Run(() => Attempt(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm2", null)));
        var reject = Task.Run(() => Attempt(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm3", "x")));
        var results = await Task.WhenAll(approve, reject);

        results.Count(r => r).ShouldBe(1);
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Status.ShouldNotBe(AccessProfileAssignmentStatus.Pending);

        static async Task<bool> Attempt(Func<Task> action)
        {
            try
            {
                await action();
                return true;
            }
            catch (AccessProfileAssignmentRejectedException ex) when (ex.Code == AccessProfileAssignmentRules.NotPending)
            {
                return false;
            }
        }
    }

    [Fact]
    public async Task Upsert_AssignsServerOwnedIdAndStatus_LiveRowKeepsId_RejectedRowIsReplaced()
    {
        var repo = new InMemoryAccessProfileRepository();
        var forged = Guid.NewGuid();
        AccessProfile Build() => new()
        {
            ProfileId = Profile, Name = "n", TenantId = Tenant, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["sales.orders"],
            Assignments = [new AccessProfileAssignment { Id = forged, Status = AccessProfileAssignmentStatus.Approved, Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1" }]
        };

        await repo.UpsertProfileAsync(Build());
        var first = (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single();
        first.Id.ShouldNotBe(forged);
        first.Id.ShouldNotBe(Guid.Empty);
        first.Status.ShouldBe(AccessProfileAssignmentStatus.Pending); // an Unmasked row without an approver never starts approved

        await repo.UpsertProfileAsync(Build());
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Id.ShouldBe(first.Id);

        await repo.DecideAssignmentAsync(Tenant, Profile, first.Id, false, "adm2", "no");
        await repo.UpsertProfileAsync(Build());
        var replaced = (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single();
        replaced.Id.ShouldNotBe(first.Id);
        replaced.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        replaced.RejectReason.ShouldBeNull();
    }
}
