using Autheris.Domain.Common;
using Autheris.Tests.Common.Fakes;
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

        var approved = await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm2", null, ProfileDecisionAudit.Entry());

        approved.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);
        approved.ApprovedBy.ShouldBe("adm2");
        approved.ApprovedAt.ShouldNotBeNull();
        approved.Id.ShouldBe(pending.Id);
    }

    [Fact]
    public async Task Decide_Reject_SetsRejectFields()
    {
        var (repo, pending) = await SeedAsync();

        var rejected = await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", " not needed ", ProfileDecisionAudit.Entry());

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
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null, ProfileDecisionAudit.Entry());

        var again = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm3", null, ProfileDecisionAudit.Entry()));
        again.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Decide_UnknownId_ThrowsKeyNotFound()
    {
        var (repo, _) = await SeedAsync();

        await Should.ThrowAsync<KeyNotFoundException>(() => repo.DecideAssignmentAsync(Tenant, Profile, Guid.NewGuid(), true, "adm2", null, ProfileDecisionAudit.Entry()));
    }

    [Fact]
    public async Task Decide_ForeignTenantId_ThrowsKeyNotFound()
    {
        var (repo, pending) = await SeedAsync();

        await Should.ThrowAsync<KeyNotFoundException>(() => repo.DecideAssignmentAsync(new TenantId("tenant-b"), Profile, pending.Id, true, "adm2", null, ProfileDecisionAudit.Entry()));
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Decide_NonUnmasked_ThrowsNotPending()
    {
        var (repo, assigned) = await SeedAsync(MaskingPolicyMode.Default);
        assigned.Status.ShouldBe(AccessProfileAssignmentStatus.Approved);

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, assigned.Id, false, "adm2", null, ProfileDecisionAudit.Entry()));
        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Decide_Approve_ByCreatorOrGrantee_IsRefused()
    {
        var (repo, pending) = await SeedAsync();

        (await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm1", null, ProfileDecisionAudit.Entry())))
            .Code.ShouldBe(AccessProfileAssignmentRules.SameApprover);
        (await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "grp", null, ProfileDecisionAudit.Entry())))
            .Code.ShouldBe(AccessProfileAssignmentRules.SelfRenewal);
        (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single().Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task Renew_Rejected_ThrowsNotPending()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null, ProfileDecisionAudit.Entry());

        var ex = await Should.ThrowAsync<AccessProfileAssignmentRejectedException>(() =>
            repo.RenewAssignmentAsync(Tenant, Profile, AccessProfileSubjectType.Group, "grp", DateTimeOffset.UtcNow.AddDays(10), "adm3"));
        ex.Code.ShouldBe(AccessProfileAssignmentRules.NotPending);
    }

    [Fact]
    public async Task Assign_OverRejected_NewIdPending_RejectFieldsCleared()
    {
        var (repo, pending) = await SeedAsync();
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", "no", ProfileDecisionAudit.Entry());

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
        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm2", null, ProfileDecisionAudit.Entry());
        var forged = Guid.NewGuid();

        var again = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "again",
            Id = forged, Status = AccessProfileAssignmentStatus.Approved
        });

        again.Id.ShouldNotBe(forged);
        again.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        AccessProfileAssignmentRules.IsEffective((await repo.GetProfileAsync(Tenant, Profile))!, again, DateTimeOffset.UtcNow, IndividualGrantLimits.Unbounded).ShouldBeFalse();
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
        await repo.DecideAssignmentAsync(Tenant, Profile, other.Id, false, "adm2", null, ProfileDecisionAudit.Entry());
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

        var approve = Task.Run(() => Attempt(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm2", null, ProfileDecisionAudit.Entry())));
        var reject = Task.Run(() => Attempt(() => repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, false, "adm3", "x", ProfileDecisionAudit.Entry())));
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

        await repo.DecideAssignmentAsync(Tenant, Profile, first.Id, false, "adm2", "no", ProfileDecisionAudit.Entry());
        await repo.UpsertProfileAsync(Build());
        var replaced = (await repo.GetProfileAsync(Tenant, Profile))!.Assignments.Single();
        replaced.Id.ShouldNotBe(first.Id);
        replaced.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        replaced.RejectReason.ShouldBeNull();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Decide_AuditSinkThrows_AssignmentStaysPending(bool approve)
    {
        var failing = new InMemoryAccessProfileRepository(_ => throw new InvalidOperationException("sink down"));
        await failing.UpsertProfileAsync(new AccessProfile { ProfileId = Profile, Name = "n", TenantId = Tenant, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["sales.orders"], CreatedBy = "adm1" });
        var pending = await failing.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "mapping"
        });

        await Should.ThrowAsync<Autheris.Application.Audit.AuditUnavailableException>(
            () => failing.DecideAssignmentAsync(Tenant, Profile, pending.Id, approve, "adm2", approve ? null : "no", ProfileDecisionAudit.Entry(approve: approve)));

        var stored = (await failing.GetProfileAsync(Tenant, Profile))!.Assignments.Single();
        stored.Status.ShouldBe(AccessProfileAssignmentStatus.Pending);
        stored.ApprovedBy.ShouldBeNull();
        stored.RejectedBy.ShouldBeNull();
    }

    [Fact]
    public async Task Decide_AuditSink_ReceivesTheEntry_BeforeStateChange()
    {
        AccessProfileAssignmentStatus? seen = null;
        InMemoryAccessProfileRepository? repo = null;
        repo = new InMemoryAccessProfileRepository(_ => seen = repo!.GetProfileAsync(Tenant, Profile).GetAwaiter().GetResult()!.Assignments.Single().Status);
        await repo.UpsertProfileAsync(new AccessProfile { ProfileId = Profile, Name = "n", TenantId = Tenant, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["sales.orders"], CreatedBy = "adm1" });
        var pending = await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment
        {
            Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1", Justification = "mapping"
        });

        await repo.DecideAssignmentAsync(Tenant, Profile, pending.Id, true, "adm2", null, ProfileDecisionAudit.Entry());

        seen.ShouldBe(AccessProfileAssignmentStatus.Pending);
    }

    [Fact]
    public async Task ListPending_AfterKey_ReturnsStrictlyLaterRowsInOrder()
    {
        var (repo, _) = await SeedAsync();
        for (var i = 0; i < 4; i++)
        {
            await repo.AssignProfileAsync(Tenant, Profile, new AccessProfileAssignment { Subject = $"g{i}", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1" });
        }

        var all = (await repo.ListPendingAssignmentsAsync(Tenant, 10)).Items.Select(i => i.Assignment.Id).ToList();
        var firstTwo = await repo.ListPendingAssignmentsAsync(Tenant, 2);
        var last = firstTwo.Items[^1].Assignment;
        var next = await repo.ListPendingAssignmentsAsync(Tenant, 10, new PendingAssignmentKey(last.AssignedAt, last.Id));

        all.Count.ShouldBe(5);
        next.Items.Select(i => i.Assignment.Id).ShouldBe(all.Skip(2));
        next.HasMore.ShouldBeFalse();
    }

    [Fact]
    public async Task ListPending_AfterKey_DoesNotCrossTenants()
    {
        var (repo, pending) = await SeedAsync();
        var other = new TenantId("tenant-b");
        await repo.UpsertProfileAsync(new AccessProfile { ProfileId = "other", Name = "o", TenantId = other, MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["a.b"], CreatedBy = "adm1" });
        await repo.AssignProfileAsync(other, "other", new AccessProfileAssignment { Subject = "grp", SubjectType = AccessProfileSubjectType.Group, CreatedBy = "adm1" });
        var key = new PendingAssignmentKey(DateTimeOffset.UtcNow.AddDays(1), Guid.Empty);

        var page = await repo.ListPendingAssignmentsAsync(Tenant, 10, key);

        page.Items.ShouldAllBe(i => i.Profile.TenantId == Tenant);
        (await repo.ListPendingAssignmentsAsync(other, 10, new PendingAssignmentKey(pending.AssignedAt.AddDays(1), Guid.Empty))).Items.ShouldAllBe(i => i.Profile.TenantId == other);
    }
}
